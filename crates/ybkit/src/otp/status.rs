//! The status structure the `OTP` applet answers with.
//!
//! Sources: `yubico:ykdef` (`status_st`), `yubico:otp-commands§Status structure` and
//! `yubico:otp-read-status` (`SDK` manual). The `HID` feature-report framing is not in anything read,
//! so this reads the six bytes of the structure and nothing around them.

use crate::Command;
use crate::management::OTP_READ_SLOT;

/// Length of the status structure.
pub const STATUS_LENGTH: usize = 6;
/// `CCID`: `INS` that reads the status.
pub const READ_STATUS_INS: u8 = 0x03;

/// The status structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Firmware version, major.
    pub major: u8,
    /// Firmware version, minor.
    pub minor: u8,
    /// Firmware version, patch (`ykdef`: build).
    pub patch: u8,
    /// Configuration sequence number; zero if there is no valid configuration.
    pub sequence: u8,
    /// The two touch-level bytes in the order received. No document read gives their byte order, so
    /// which of them carries the [`StatusBit`](super::StatusBit) bits is left to the caller.
    pub touch_level: [u8; 2],
}

impl Status {
    /// Read the structure. `None` unless `bytes` is exactly [`STATUS_LENGTH`] long; an `APDU` status
    /// word is not part of it.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let &[major, minor, patch, sequence, first, second] = bytes else {
            return None;
        };
        Some(Self {
            major,
            minor,
            patch,
            sequence,
            touch_level: [first, second],
        })
    }
}

/// `CCID`: `INS` of a request to the `OTP` applet, whose `P1` is a slot
/// (`yubico:get-device-info§Command APDU info`). Other slots **write**.
pub const API_REQUEST_INS: u8 = 0x01;

/// The `CCID` command that reads the device information through the `OTP` applet: the request for
/// slot [`OTP_READ_SLOT`] (firmware 4.1 and later). Send it
/// after selecting [`AID`](super::AID). Read the answer with
/// [`DeviceInfo::parse`](crate::management::read::DeviceInfo::parse). It changes nothing.
#[must_use]
pub fn read_device_info() -> Command {
    Command {
        cla: 0x00,
        ins: API_REQUEST_INS,
        p1: OTP_READ_SLOT,
        p2: 0x00,
        data: Vec::new(),
    }
}

/// The `CCID` command that reads the status (`otp-read-status§Command APDU info`, firmware 3 and
/// later). Send it after selecting [`AID`](super::AID). It changes nothing.
#[must_use]
pub fn read_status() -> Command {
    Command {
        cla: 0x00,
        ins: READ_STATUS_INS,
        p1: 0x00,
        p2: 0x00,
        data: Vec::new(),
    }
}
