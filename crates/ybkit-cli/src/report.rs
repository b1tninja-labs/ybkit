//! Device information as text.

use std::fmt::Write as _;

use ybkit::management::read::{CapabilityBytes, DeviceInfo};
use ybkit::management::{Capability, form_factor};

fn name(capability: Capability) -> &'static str {
    match capability {
        Capability::Otp => "OTP",
        Capability::U2f => "U2F",
        Capability::Ccid => "CCID",
        Capability::OpenPgp => "OpenPGP",
        Capability::Piv => "PIV",
        Capability::Oath => "OATH",
        Capability::Ctap2 => "FIDO2",
    }
}

fn names(bits: u16) -> String {
    let names: Vec<&str> = Capability::ALL
        .iter()
        .filter(|c| bits & c.bit() != 0)
        .map(|c| name(*c))
        .collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// The guide gives no byte order; two bytes are read high byte first, and the raw value is shown.
fn capabilities(field: CapabilityBytes) -> String {
    let bits = match field {
        CapabilityBytes::One(byte) => u16::from(byte),
        CapabilityBytes::Two(pair) => u16::from_be_bytes(pair),
    };
    format!("{} ({bits:#06x})", names(bits))
}

/// Lower-case hexadecimal, two digits a byte.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// One line for each field the answer carried.
pub fn render(info: &DeviceInfo) -> String {
    let mut lines: Vec<(&str, String)> = Vec::new();
    if let Some([major, minor, build]) = info.firmware {
        lines.push(("firmware", format!("{major}.{minor}.{build}")));
    }
    if let Some(serial) = info.serial {
        lines.push(("serial", serial.to_string()));
    }
    if let Some(byte) = info.form_factor {
        let body = form_factor(byte).map_or_else(
            || "unknown".to_owned(),
            |(body, line)| format!("{body:?}, {line:?}"),
        );
        lines.push(("form factor", format!("{body} ({byte:#04x})")));
    }
    if let Some(field) = info.supported_usb {
        lines.push(("USB supported", capabilities(field)));
    }
    if let Some(field) = info.enabled_usb {
        lines.push(("USB enabled", capabilities(field)));
    }
    if let Some(pair) = info.supported_nfc {
        lines.push(("NFC supported", capabilities(CapabilityBytes::Two(pair))));
    }
    if let Some(pair) = info.enabled_nfc {
        lines.push(("NFC enabled", capabilities(CapabilityBytes::Two(pair))));
    }
    if let Some(flags) = info.device_flags {
        lines.push(("device flags", format!("{flags:#04x}")));
    }
    if let Some(locked) = info.locked {
        lines.push((
            "configuration lock",
            if locked { "set" } else { "not set" }.to_owned(),
        ));
    }
    if let Some(byte) = info.iap_detection {
        lines.push(("iAP detection", format!("{byte:#04x}")));
    }
    let mut text = String::new();
    for (label, value) in lines {
        let _ = writeln!(text, "{label:<20}{value}");
    }
    for (tag, value) in &info.unknown {
        let _ = writeln!(text, "{:<20}{value:02x?}", format!("tag {tag:#04x}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use ybkit::management::read::DeviceInfo;

    #[test]
    fn openpgp_supported_but_not_enabled_shows_as_such() {
        let info = DeviceInfo::parse(&[
            13, 0x01, 2, 0x02, 0x3f, 0x03, 2, 0x02, 0x02, 0x05, 3, 5, 7, 4,
        ])
        .unwrap();
        let text = super::render(&info);
        let line = |label: &str| {
            text.lines()
                .find(|l| l.starts_with(label))
                .unwrap()
                .to_owned()
        };
        assert!(line("USB supported").contains("OpenPGP"));
        assert!(!line("USB enabled").contains("OpenPGP"));
        assert!(line("firmware").ends_with("5.7.4"));
    }

    #[test]
    fn the_iap_byte_is_named_and_the_next_tag_is_not() {
        let info = DeviceInfo::parse(&[6, 0x0f, 1, 0, 0x10, 1, 0]).unwrap();
        assert_eq!(
            super::render(&info),
            "iAP detection       0x00\ntag 0x10            [00]\n"
        );
    }
}
