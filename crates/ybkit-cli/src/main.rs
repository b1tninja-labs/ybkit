//! `ybkit`: read a `YubiKey`'s device information. It never writes configuration: the only things it
//! sends are `CTAPHID_INIT` and the device-information read.
//!
//! A device is opened only when it is named with `--device`.

mod device;
mod report;

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ybkit::management::read::DeviceInfo;

const USAGE: &str = "usage:
  ybkit info --device <HID path or Windows instance id>
  ybkit decode <hex of a device-information answer>

Windows: the FIDO interface opens only from an administrator terminal. Find the instance id with
  Get-PnpDevice -PresentOnly -Class HIDClass | Where-Object InstanceId -like 'HID\\VID_1050*'
Linux: the device is the key's /dev/hidrawN.";

/// How long a device may take before the program gives up.
const TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["info", "--device", name] => info(name),
        ["decode", hex] => decode(hex),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(info) => {
            print!("{}", report::render(&info));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn info(name: &str) -> Result<DeviceInfo, String> {
    let path = device::path(name);
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| format!("cannot open {path}: {error}"))?;
    // Reads block, and `std` gives no timeout for a device.
    std::thread::spawn(|| {
        std::thread::sleep(TIMEOUT);
        eprintln!("the device did not answer in {} s", TIMEOUT.as_secs());
        std::process::exit(1);
    });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    // Only has to differ from another program's nonce, not to be secret.
    let nonce = u64::try_from(now.as_nanos() & u128::from(u64::MAX)).unwrap_or_default();
    let data = device::read_info(&mut file, nonce.to_be_bytes())?;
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
