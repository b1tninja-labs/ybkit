//! The management interface: device information and configuration.
//!
//! Sources: `yubico:config-reference` (a reference guide, not a specification), cross-checked for the
//! slot numbers against `yubico:ykdef`; the applet identifier is from the example in
//! `yubico:bio-mpe`.

use crate::Command;
use crate::codes::codes;
use crate::otp::Slot;
use crate::otp::status::API_REQUEST_INS;

pub mod read;
pub mod write;

/// The applet identifier of the management application, as an example `SELECT`s it.
pub const AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17];
/// `CCID`: `INS` that reads device information.
pub const CCID_READ_INS: u8 = 0x1d;
/// `CCID`: `INS` that writes device configuration.
pub const CCID_WRITE_INS: u8 = 0x1c;
/// `OTP` interface: slot that reads device information.
pub const OTP_READ_SLOT: u8 = 0x13;
/// `OTP` interface: slot that writes device configuration.
pub const OTP_WRITE_SLOT: u8 = 0x15;
/// `FIDO` `HID` command that reads device information.
pub const FIDO_READ_COMMAND: u8 = 0xc2;
/// `FIDO` `HID` command that writes device configuration.
pub const FIDO_WRITE_COMMAND: u8 = 0xc3;
/// `FIDO` `HID` command that sets the `USB` mode of a key before the 5 series: vendor command `40`
/// (`yubico:yubikit-management`, `CTAP_YUBIKEY_DEVICE_CONFIG = 64`) with the initialization bit.
/// **That its payload is the four bytes of [`Mode::record`] is inferred.**
pub const FIDO_MODE_COMMAND: u8 = 0xc0;
/// Length of the configuration lock.
pub const LOCK_LENGTH: usize = 16;

/// The `USB` interfaces of a key before the 5 series (`ykdef`'s `MODE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `OTP` only.
    Otp = 0x00,
    /// `CCID` only.
    Ccid = 0x01,
    /// `OTP` and `CCID`.
    OtpCcid = 0x02,
    /// `U2F` only.
    U2f = 0x03,
    /// `OTP` and `U2F`.
    OtpU2f = 0x04,
    /// `U2F` and `CCID`.
    U2fCcid = 0x05,
    /// `OTP`, `U2F` and `CCID`.
    OtpU2fCcid = 0x06,
}

impl Mode {
    /// Every mode, in the order of its number.
    pub const ALL: [Self; 7] = [
        Self::Otp,
        Self::Ccid,
        Self::OtpCcid,
        Self::U2f,
        Self::OtpU2f,
        Self::U2fCcid,
        Self::OtpU2fCcid,
    ];

    /// Whether the mode has the `OTP` keyboard interface.
    #[must_use]
    pub const fn otp(self) -> bool {
        matches!(
            self,
            Self::Otp | Self::OtpCcid | Self::OtpU2f | Self::OtpU2fCcid
        )
    }

    /// Whether the mode has the `U2F` interface.
    #[must_use]
    pub const fn u2f(self) -> bool {
        matches!(
            self,
            Self::U2f | Self::OtpU2f | Self::U2fCcid | Self::OtpU2fCcid
        )
    }

    /// Whether the mode has the smart-card interface.
    #[must_use]
    pub const fn ccid(self) -> bool {
        matches!(
            self,
            Self::Ccid | Self::OtpCcid | Self::U2fCcid | Self::OtpU2fCcid
        )
    }

    /// `ykdef`'s `device_config_st`: the mode, the challenge-response timeout in seconds and the
    /// auto-eject time, low byte first. The eject flag is not set and the eject time is zero, which
    /// turns it off: `ykdef` counts that time in tens of seconds, `yubico:ykpersonalize-manual` in
    /// seconds, so no other value is sent.
    #[must_use]
    pub const fn record(self, challenge_response_timeout: u8) -> [u8; 4] {
        [self as u8, challenge_response_timeout, 0, 0]
    }

    /// The `CCID` command for the `OTP` application that sets this mode: `00 01`, `P1` the slot
    /// `SLOT_DEVICE_CONFIG`, and [`Mode::record`]. **Composed from `yubico:otp-commands` and `ykdef`;
    /// no page shows it whole.**
    #[must_use]
    pub fn command(self, challenge_response_timeout: u8) -> Command {
        Command {
            cla: 0x00,
            ins: API_REQUEST_INS,
            p1: Slot::DeviceConfig.code(),
            p2: 0x00,
            data: self.record(challenge_response_timeout).to_vec(),
        }
    }
}

codes! {
    /// Tags of the device-information response (`config-reference§Reading Information`, and for `0x0f`
    /// `yubico:u2f-commands§table-1-list-of-deviceinfo-elements`).
    InfoTag {
        /// Applications the `USB` interface supports.
        SupportedUsb = 0x01,
        /// Serial number, four bytes big-endian.
        Serial = 0x02,
        /// Applications enabled on `USB`.
        EnabledUsb = 0x03,
        /// Form factor.
        FormFactor = 0x04,
        /// Firmware version, major, minor, build.
        FirmwareVersion = 0x05,
        /// Auto-eject timeout.
        AutoEjectTimeout = 0x06,
        /// Challenge-response timeout.
        ChallengeResponseTimeout = 0x07,
        /// Device flags.
        DeviceFlags = 0x08,
        /// Whether the configuration lock is set.
        Locked = 0x0a,
        /// Applications the `NFC` interface supports.
        SupportedNfc = 0x0d,
        /// Applications enabled on `NFC`.
        EnabledNfc = 0x0e,
        /// `iAP` detection, one byte, "currently ignored". The page lists it for the `U2F` read; that it
        /// means the same in the `FIDO`, `CCID` and `OTP` reads is an inference.
        IapDetection = 0x0f,
    }
}

codes! {
    /// Tags a configuration write may carry (`config-reference§Writing Information`).
    ///
    /// Reboot is absent on purpose. The guide gives `0x0c` both to it and to enabled `NFC`
    /// capabilities; for `NFC` the `0x0e` of `yubico:set-device-info` is taken, which is an inference
    /// between sources that disagree (`docs/sources.md`).
    WriteTag {
        /// Applications to enable on `USB`.
        EnabledUsb = 0x03,
        /// Auto-eject timeout.
        AutoEjectTimeout = 0x06,
        /// Challenge-response timeout.
        ChallengeResponseTimeout = 0x07,
        /// Device flags.
        DeviceFlags = 0x08,
        /// A new configuration lock.
        SetLock = 0x0a,
        /// The current configuration lock.
        Unlock = 0x0b,
        /// Applications to enable on `NFC`.
        EnabledNfc = 0x0e,
    }
}

/// One application bit of a capabilities value (`config-reference§List of Capabilities`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Capability {
    /// One-time passwords.
    Otp = 0x0001,
    /// `U2F`.
    U2f = 0x0002,
    /// The `CCID` interface; not settable.
    Ccid = 0x0004,
    /// `OpenPGP`.
    OpenPgp = 0x0008,
    /// `PIV`.
    Piv = 0x0010,
    /// `OATH`.
    Oath = 0x0020,
    /// `CTAP2`.
    Ctap2 = 0x0200,
}

impl Capability {
    /// Every application bit the guide names.
    pub const ALL: &'static [Self] = &[
        Self::Otp,
        Self::U2f,
        Self::Ccid,
        Self::OpenPgp,
        Self::Piv,
        Self::Oath,
        Self::Ctap2,
    ];

    /// The bit on the wire.
    #[must_use]
    pub const fn bit(self) -> u16 {
        self as u16
    }
}

codes! {
    /// Device flag bits (`config-reference§Device Flags`).
    DeviceFlag {
        /// In `CCID`-only mode the button ejects and inserts the card.
        Eject = 0x80,
        /// Remote wake-up over `USB`.
        RemoteWakeup = 0x40,
    }
}

/// The body a form-factor byte names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormFactor {
    /// Keychain, `USB-A`.
    KeychainUsbA,
    /// Nano, `USB-A`.
    NanoUsbA,
    /// Keychain, `USB-C`.
    KeychainUsbC,
    /// Nano, `USB-C`.
    NanoUsbC,
    /// Keychain, Lightning and `USB-C`.
    KeychainLightningUsbC,
    /// Bio, `USB-A`.
    BioUsbA,
    /// Bio, `USB-C`.
    BioUsbC,
}

/// The product line a form-factor byte names (the last two since firmware 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// A `YubiKey` of the standard line.
    Standard,
    /// A Security Key.
    SecurityKey,
    /// A `FIPS` `YubiKey`.
    Fips,
}

/// Decode a form-factor byte (`config-reference§Form Factor`). `None` for "undefined" (zero) and for
/// any byte the table does not list. A Bio key is listed under one byte for two lines and is reported
/// as [`Line::Standard`].
#[must_use]
pub const fn form_factor(byte: u8) -> Option<(FormFactor, Line)> {
    use FormFactor as F;
    use Line::{Fips, SecurityKey, Standard};
    Some(match byte {
        0x01 => (F::KeychainUsbA, Standard),
        0x02 => (F::NanoUsbA, Standard),
        0x03 => (F::KeychainUsbC, Standard),
        0x04 => (F::NanoUsbC, Standard),
        0x05 => (F::KeychainLightningUsbC, Standard),
        0x06 => (F::BioUsbA, Standard),
        0x07 => (F::BioUsbC, Standard),
        0x41 => (F::KeychainUsbA, SecurityKey),
        0x43 => (F::KeychainUsbC, SecurityKey),
        0x81 => (F::KeychainUsbA, Fips),
        0x82 => (F::NanoUsbA, Fips),
        0x83 => (F::KeychainUsbC, Fips),
        0x84 => (F::NanoUsbC, Fips),
        0x85 => (F::KeychainLightningUsbC, Fips),
        _ => return None,
    })
}
