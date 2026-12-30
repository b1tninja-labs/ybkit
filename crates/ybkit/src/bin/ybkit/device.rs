//! The exchange with a `HID` device opened as a file.

use std::io::{Read, Write};

use ybkit::ctaphid::{self, Answer, NONCE_LENGTH, PACKET_LENGTH};
use ybkit::management::FIDO_READ_COMMAND;
use zeroize::Zeroizing;

/// The device interface class of `HID` on Windows, as this machine's registry lists it.
const WINDOWS_HID_CLASS: &str = "{4d1e55b2-f16f-11cf-88cb-001111000030}";
/// Packets of other channels to pass over before giving up.
const PACKET_LIMIT: usize = 256;
/// The same while waiting for a touch, when keepalives keep arriving; the clock ends the wait.
const WAITING_LIMIT: usize = 100_000;

/// Turn a Windows instance id (`HID\VID_…\…`) into the path that opens it; leave a path as it is.
pub fn path(name: &str) -> String {
    if name.to_ascii_uppercase().starts_with(r"HID\") {
        format!(r"\\?\{}#{WINDOWS_HID_CLASS}", name.replace('\\', "#"))
    } else {
        name.to_owned()
    }
}

/// Ask for a channel, then for the device information. Returns the answer's bytes.
pub fn read_info(
    device: &mut (impl Read + Write),
    nonce: [u8; NONCE_LENGTH],
) -> Result<Vec<u8>, String> {
    let (channel, _) = open_channel(device, nonce)?;
    send(device, channel, FIDO_READ_COMMAND, &[])?;
    let mut answer = Answer::new(channel, FIDO_READ_COMMAND);
    receive(device, &mut answer, PACKET_LIMIT)
}

/// Ask for a channel, then send `authenticatorReset`, once. Returns the `CTAP` status byte.
pub fn reset(device: &mut (impl Read + Write), nonce: [u8; NONCE_LENGTH]) -> Result<u8, String> {
    let (channel, capabilities) = open_channel(device, nonce)?;
    if capabilities & ctaphid::CAPABILITY_CBOR == 0 {
        return Err("this device does not take CTAP2 commands; no reset was sent".to_owned());
    }
    let unknown = "Whether the key was reset is unknown";
    send(
        device,
        channel,
        ctaphid::CBOR,
        &[ctaphid::AUTHENTICATOR_RESET],
    )?;
    let mut answer = Answer::new(channel, ctaphid::CBOR);
    let answer = receive(device, &mut answer, WAITING_LIMIT)
        .map_err(|error| format!("{error}. {unknown}"))?;
    answer
        .first()
        .copied()
        .ok_or_else(|| format!("an empty answer. {unknown}"))
}

/// Ask for a channel for `CTAP2` commands; a device that takes none gets nothing more.
pub fn open_cbor(
    device: &mut (impl Read + Write),
    nonce: [u8; NONCE_LENGTH],
) -> Result<u32, String> {
    let (channel, capabilities) = open_channel(device, nonce)?;
    if capabilities & ctaphid::CAPABILITY_CBOR == 0 {
        return Err(
            "this device does not take CTAP2 commands; only CTAPHID_INIT was sent".to_owned(),
        );
    }
    Ok(channel)
}

/// Send one `CTAP2` request (the command byte and its `CBOR`) on `channel`, once. Returns the
/// answer: the `CTAP` status byte and, on success, `CBOR`. The clock ends a wait, not a count of
/// keepalives.
pub fn cbor(
    device: &mut (impl Read + Write),
    channel: u32,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    send(device, channel, ctaphid::CBOR, request)?;
    let mut answer = Answer::new(channel, ctaphid::CBOR);
    receive(device, &mut answer, WAITING_LIMIT)
}

/// The channel the device gives, and its capability flags.
pub fn open_channel(
    device: &mut (impl Read + Write),
    nonce: [u8; NONCE_LENGTH],
) -> Result<(u32, u8), String> {
    send(device, ctaphid::BROADCAST_CHANNEL, ctaphid::INIT, &nonce)?;
    loop {
        let mut answer = Answer::new(ctaphid::BROADCAST_CHANNEL, ctaphid::INIT);
        let answer = receive(device, &mut answer, PACKET_LIMIT)?;
        if let Some(channel) = ctaphid::init_channel(&answer, nonce).map_err(|e| e.to_string())? {
            // `init_channel` has checked that there are 17 bytes.
            return Ok((channel, answer[ctaphid::CAPABILITIES_AT]));
        }
    }
}

/// Write each packet as a `HID` output report: the report number, zero, then the packet.
pub fn send(device: &mut impl Write, channel: u32, command: u8, data: &[u8]) -> Result<(), String> {
    // A configuration write carries lock codes, so the copies made here are wiped.
    let packets = ctaphid::packets(channel, command, data).map_err(|e| e.to_string())?;
    let packets = Zeroizing::new(packets);
    for packet in packets.iter() {
        let mut report = Zeroizing::new([0; PACKET_LENGTH + 1]);
        report[1..].copy_from_slice(packet);
        device
            .write_all(report.as_slice())
            .map_err(|error| format!("cannot write to the device: {error}"))?;
    }
    Ok(())
}

pub fn receive(
    device: &mut impl Read,
    answer: &mut Answer,
    limit: usize,
) -> Result<Vec<u8>, String> {
    for _ in 0..limit {
        // Windows puts the report number first; Linux gives the packet alone.
        let mut report = [0; PACKET_LENGTH + 1];
        let count = device
            .read(&mut report)
            .map_err(|error| format!("cannot read from the device: {error}"))?;
        let start = match count {
            PACKET_LENGTH => 0,
            n if n == PACKET_LENGTH + 1 => 1,
            n => return Err(format!("a report of {n} bytes, not {PACKET_LENGTH}")),
        };
        let mut packet = [0; PACKET_LENGTH];
        packet.copy_from_slice(&report[start..start + PACKET_LENGTH]);
        if let Some(data) = answer.push(&packet).map_err(|e| e.to_string())? {
            return Ok(data);
        }
    }
    Err("no answer on this channel".to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read, Write};

    /// Stands in for a device: records what is written and plays back reports.
    struct Fake {
        written: Vec<Vec<u8>>,
        reports: VecDeque<Vec<u8>>,
    }

    impl Read for Fake {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let report = self.reports.pop_front().unwrap_or_default();
            buffer[..report.len()].copy_from_slice(&report);
            Ok(report.len())
        }
    }

    impl Write for Fake {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.written.push(buffer.to_vec());
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn report(length: usize, bytes: &[u8]) -> Vec<u8> {
        let mut report = vec![0; length];
        report[length - 64..][..bytes.len()].copy_from_slice(bytes);
        report
    }

    #[test]
    fn only_init_and_the_read_are_sent_with_either_report_shape() {
        let nonce = [9; 8];
        for length in [64, 65] {
            let mut init = vec![0xff, 0xff, 0xff, 0xff, 0x86, 0, 17];
            init.extend(nonce);
            init.extend([0, 0, 0, 3, 2, 5, 7, 4, 5]);
            let mut fake = Fake {
                written: Vec::new(),
                reports: VecDeque::from([
                    report(length, &init),
                    report(length, &[0, 0, 0, 3, 0xc2, 0, 2, 1, 0]),
                ]),
            };
            assert_eq!(super::read_info(&mut fake, nonce), Ok(vec![1, 0]));
            let commands: Vec<u8> = fake.written.iter().map(|w| w[5]).collect();
            assert_eq!(commands, [0x86, 0xc2]);
            assert!(fake.written.iter().all(|w| w.len() == 65 && w[0] == 0));
            assert_eq!(fake.written[1][1..8], [0, 0, 0, 3, 0xc2, 0, 0]);
        }
    }

    #[test]
    fn a_short_report_is_refused() {
        let mut fake = Fake {
            written: Vec::new(),
            reports: VecDeque::new(),
        };
        assert!(super::read_info(&mut fake, [0; 8]).is_err());
    }

    #[test]
    fn an_instance_id_becomes_a_path() {
        assert_eq!(
            super::path(r"HID\VID_1050&PID_0402\9&1&0&0000"),
            r"\\?\HID#VID_1050&PID_0402#9&1&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}"
        );
        assert_eq!(super::path("/dev/hidraw3"), "/dev/hidraw3");
    }
}
