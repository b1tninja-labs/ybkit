//! The `OTP` interface. Source: `yubico:ykdef` (`ykdef.h`, source code from an archived repository,
//! covering hardware up to the `YubiKey` 4); the applet identifier is from the examples in
//! `yubico:otp-read-status` and `yubico:otp-configure-slot` (`SDK` manual).

use crate::codes::codes;

pub mod config;
pub mod status;

/// The checksum inside a Yubico `OTP` passcode: the one's complement of it is what the passcode
/// carries, little-endian (`yubico:yubico-otp§Checksum`, `iso:13239@2002§4.2.5.2`). Over the
/// passcode with its checksum, this gives [`CHECKSUM_RESIDUAL`]. **That a configuration frame uses
/// the same is not stated anywhere read**, so [`config::configure`] still takes the caller's.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    data.iter().fold(0xffff, |crc, &byte| {
        (0..8).fold(crc ^ u16::from(byte), |crc, _| {
            (crc >> 1) ^ (0x8408 * (crc & 1))
        })
    })
}

/// What [`checksum`] gives over a passcode that carries a correct checksum.
pub const CHECKSUM_RESIDUAL: u16 = 0xf0b8;

/// The applet identifier the manual's examples `SELECT` over `CCID`.
pub const AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01];
/// Yubico's `USB` vendor identifier.
pub const USB_VENDOR_ID: u16 = 0x1050;
/// Payload bytes in one frame.
pub const FRAME_PAYLOAD_LENGTH: usize = 64;

codes! {
    /// The slot byte of a frame: what the frame asks for.
    Slot {
        /// Write configuration 1.
        Config1 = 0x01,
        /// Navigation; first-generation hardware only.
        Nav = 0x02,
        /// Write configuration 2.
        Config2 = 0x03,
        /// Update configuration 1.
        Update1 = 0x04,
        /// Update configuration 2.
        Update2 = 0x05,
        /// Swap configurations 1 and 2.
        Swap = 0x06,
        /// Write the `NDEF` record of slot 1.
        Ndef1 = 0x08,
        /// Write the `NDEF` record of slot 2.
        Ndef2 = 0x09,
        /// Read the serial number.
        DeviceSerial = 0x10,
        /// Write the device configuration record.
        DeviceConfig = 0x11,
        /// Write the scan-code map.
        ScanMap = 0x12,
        /// Read device information.
        DeviceInfo = 0x13,
        /// Write device information.
        SetDeviceInfo = 0x15,
        /// Yubico `OTP` challenge to slot 1.
        ChallengeOtp1 = 0x20,
        /// Yubico `OTP` challenge to slot 2.
        ChallengeOtp2 = 0x28,
        /// `HMAC-SHA1` challenge to slot 1.
        ChallengeHmac1 = 0x30,
        /// `HMAC-SHA1` challenge to slot 2.
        ChallengeHmac2 = 0x38,
    }
}

codes! {
    /// Bits of the touch-level field of the status block.
    StatusBit {
        /// Configuration 1 is valid (firmware 2.1).
        Config1Valid = 0x01,
        /// Configuration 2 is valid (firmware 2.1).
        Config2Valid = 0x02,
        /// Configuration 1 needs a touch (firmware 3.0).
        Config1Touch = 0x04,
        /// Configuration 2 needs a touch (firmware 3.0).
        Config2Touch = 0x08,
        /// The `LED` behaviour is inverted.
        LedInverted = 0x10,
    }
}
