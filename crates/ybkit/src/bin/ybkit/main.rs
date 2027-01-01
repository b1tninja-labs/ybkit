//! `ybkit`: read a `YubiKey`'s device information and applications, change and unblock `PIN`s, and
//! reset applications, set the `OATH` password and the `FIDO` `PIN`, and list and delete `FIDO`
//! credentials, among other things.
//! `info --device` sends only `CTAPHID_INIT` and the device-information read;
//! the other reads and each command that changes something are their own subcommands (`admin`).
//!
//! A device or reader is opened only when it is named with `--device` or `--reader`.

mod admin;
mod cbor;
mod config;
mod crypto;
mod date;
mod device;
mod fido;
mod hsmauth;
mod info;
mod names;
mod oath;
mod oath_accounts;
mod openpgp;
mod otp_write;
mod pcsc;
mod piv;
mod piv_manage;
mod report;
mod sd;

use std::io::{BufRead, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ybkit::management::read::DeviceInfo;

const USAGE: &str = "usage:
  ybkit info --device <HID path or Windows instance id>
  ybkit decode <hex of a device-information answer>

Windows: the FIDO interface opens only from an administrator terminal. Find the instance id with
  Get-PnpDevice -PresentOnly -Class HIDClass | Where-Object InstanceId -like 'HID\\VID_1050*'
Linux: the device is the key's /dev/hidrawN.";

/// How long a device may take to answer a request before the program gives up.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The same when it waits for a touch: `fido:ctap-2.3§5` calls 30 s a reasonable wait.
const TOUCH_TIMEOUT: Duration = Duration::from_secs(60);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        [
            "readers" | "openpgp" | "piv" | "oath" | "otp" | "sd" | "fido" | "config" | "hsmauth",
            ..,
        ]
        | ["info", "--reader", ..] => admin::run(&args, &mut System).map(|line| line + "\n"),
        _ => run(&args, |path| open_device(path, TIMEOUT)).map(|info| report::render(&info)),
    };
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// The real terminal, `PC/SC` service and devices.
struct System;

impl admin::Host for System {
    type Hid = Timed;

    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }

    fn input_visible(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn read_line(&mut self) -> Result<String, String> {
        line_from(&mut std::io::stdin().lock())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        pcsc::readers()
    }

    fn with_card(
        &mut self,
        reader: &str,
        session: &mut dyn FnMut(&mut dyn pcsc::Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        pcsc::with_card(reader, session)
    }

    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn open_hid(&mut self, path: &str) -> Result<Timed, String> {
        open_device(path, TOUCH_TIMEOUT)
    }

    fn random(&mut self, buffer: &mut [u8]) -> Result<(), String> {
        getrandom::fill(buffer)
            .map_err(|error| format!("the operating system gave no random bytes: {error}"))
    }
}

/// Room for any line that is asked for, so that reading one does not move it.
const LINE_ROOM: usize = 4096;

/// One line without its ending, in the buffer it was read into, so that the caller who wipes it
/// wipes the only copy made here. The standard library's own input buffer keeps the bytes it read.
fn line_from(input: &mut impl BufRead) -> Result<String, String> {
    let mut line = String::with_capacity(LINE_ROOM);
    let count = input
        .read_line(&mut line)
        .map_err(|error| format!("cannot read standard input: {error}"))?;
    if count == 0 {
        return Err("standard input ended; nothing was sent".to_owned());
    }
    line.truncate(line.trim_end_matches(['\r', '\n']).len());
    Ok(line)
}

/// Carry out one command line. `open` is called only by `info`, with the path of the device named.
fn run<D: Read + Write>(
    args: &[&str],
    open: impl FnOnce(&str) -> Result<D, String>,
) -> Result<DeviceInfo, String> {
    match args {
        ["info", "--device", name] => info(name, open),
        ["decode", hex] => decode(hex),
        _ => Err(format!("{USAGE}\n\n{}", admin::USAGE)),
    }
}

/// An opened device with a limit on each wait for an answer. The time a person takes to type between
/// two requests does not count.
struct Timed {
    file: std::fs::File,
    clock: Arc<Mutex<Clock>>,
}

/// When the last request was written, and whether an answer to it is being waited for.
struct Clock {
    sent: Instant,
    reading: bool,
}

impl Timed {
    fn mark(&self, change: impl FnOnce(&mut Clock)) {
        if let Ok(mut clock) = self.clock.lock() {
            change(&mut clock);
        }
    }
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.mark(|clock| clock.reading = true);
        let count = self.file.read(buffer);
        self.mark(|clock| clock.reading = false);
        count
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.mark(|clock| clock.sent = Instant::now());
        self.file.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Open the device and watch the clock on it.
fn open_device(path: &str, limit: Duration) -> Result<Timed, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| format!("cannot open {path}: {error}"))?;
    let clock = Arc::new(Mutex::new(Clock {
        sent: Instant::now(),
        reading: false,
    }));
    // Reads block, and `std` gives no timeout for a device.
    let watched = Arc::downgrade(&clock);
    std::thread::spawn(move || {
        while let Some(clock) = watched.upgrade() {
            let late = clock
                .lock()
                .is_ok_and(|clock| clock.reading && clock.sent.elapsed() > limit);
            if late {
                eprintln!("the device did not answer in {} s", limit.as_secs());
                std::process::exit(1);
            }
            drop(clock);
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    Ok(Timed { file, clock })
}

fn info<D: Read + Write>(
    name: &str,
    open: impl FnOnce(&str) -> Result<D, String>,
) -> Result<DeviceInfo, String> {
    let mut transport = open(&device::path(name))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Only has to differ from another program's nonce, not to be secret.
    let nonce = u64::try_from(now.as_nanos() & u128::from(u64::MAX)).unwrap_or_default();
    let data = device::read_info(&mut transport, nonce.to_be_bytes())?;
    DeviceInfo::parse(&data).map_err(|error| format!("cannot read the answer: {error}"))
}

fn decode(hex: &str) -> Result<DeviceInfo, String> {
    let digits: Vec<u32> = hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16))
        .collect::<Option<_>>()
        .ok_or("that is not hexadecimal")?;
    if digits.len() % 2 != 0 {
        return Err("an odd number of hexadecimal digits".to_owned());
    }
    let data: Vec<u8> = digits
        .chunks(2)
        .filter_map(|pair| u8::try_from(pair[0] * 16 + pair[1]).ok())
        .collect();
    DeviceInfo::parse(&data).map_err(|error| format!("cannot read the answer: {error}"))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read, Write};

    use ybkit::ctaphid;
    use ybkit::management::FIDO_READ_COMMAND;

    /// Stands in for a device. It answers `CTAPHID_INIT` with the nonce it was sent, then one read,
    /// and records every write.
    #[derive(Default)]
    struct Fake {
        written: Vec<Vec<u8>>,
        reports: VecDeque<[u8; 64]>,
    }

    impl Read for Fake {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(report) = self.reports.pop_front() else {
                return Ok(0);
            };
            buffer[..report.len()].copy_from_slice(&report);
            Ok(report.len())
        }
    }

    impl Write for Fake {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if self.written.is_empty() {
                let mut init = [0; 64];
                init[..7].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, ctaphid::INIT, 0, 17]);
                init[7..15].copy_from_slice(&buffer[8..16]);
                init[15..19].copy_from_slice(&[0, 0, 0, 3]);
                let mut answer = [0; 64];
                answer[..7].copy_from_slice(&[0, 0, 0, 3, FIDO_READ_COMMAND, 0, 4]);
                answer[7..11].copy_from_slice(&[3, 0x0a, 1, 1]);
                self.reports.extend([init, answer]);
            }
            self.written.push(buffer.to_vec());
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An output report: the report number, zero, then the packet.
    fn output(start: &[u8]) -> Vec<u8> {
        let mut report = vec![0; 65];
        report[1..=start.len()].copy_from_slice(start);
        report
    }

    #[test]
    fn a_line_is_read_into_one_buffer_and_not_copied_out_of_it() {
        let line = super::line_from(&mut &b"123456\r\nrest"[..]).unwrap();
        assert_eq!(line, "123456");
        // A copy of the line would be only as long as the line.
        assert!(line.capacity() >= super::LINE_ROOM);
    }

    #[test]
    fn a_file_is_read_into_one_wiped_buffer() {
        use crate::admin::Host;
        use zeroize::Zeroizing;
        let path = std::env::temp_dir().join(format!("ybkit-read-{}", std::process::id()));
        std::fs::write(&path, [7; 3000]).unwrap();
        let read = super::System.read_file(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        let bytes: Zeroizing<Vec<u8>> = read.unwrap();
        assert_eq!(bytes.len(), 3000);
        assert_eq!(bytes.capacity(), crate::openpgp::manage::FILE_LIMIT + 2);
    }

    #[test]
    fn info_sends_only_init_and_the_device_information_read() {
        let mut fake = Fake::default();
        let mut opened = Vec::new();
        let info = super::run(&["info", "--device", "/dev/fake"], |path| {
            opened.push(path.to_owned());
            Ok(&mut fake)
        })
        .unwrap();
        assert_eq!(info.locked, Some(true));
        assert_eq!(opened, ["/dev/fake"]);
        assert_eq!(fake.written.len(), 2, "{:02x?}", fake.written);
        // The nonce is the only part that changes from run to run.
        let mut init = output(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 8]);
        init[8..16].copy_from_slice(&fake.written[0][8..16]);
        assert_eq!(fake.written[0], init);
        assert_eq!(fake.written[1], output(&[0, 0, 0, 3, 0xc2, 0, 0]));
    }

    #[test]
    fn no_other_command_line_opens_a_device() {
        for args in [
            &["decode", "00"][..],
            &["info"],
            &["info", "--device"],
            &["info", "--device", "a", "b"],
            &["write", "--device", "a"],
            &[],
        ] {
            let _ = super::run(args, |_| -> Result<Fake, String> {
                panic!("{args:?} opened a device")
            });
        }
    }
}
