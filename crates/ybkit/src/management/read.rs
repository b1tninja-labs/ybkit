//! The answer to the device-information read (`config-reference§Reading Information`).
//!
//! Widths the guide does not give (the two-byte capability fields among them) are from the data layout
//! in `yubico:set-device-info` (`SDK` manual).
//!
//! This module builds nothing that changes a device. The read carries no data: it is
//! [`CCID_READ_INS`](super::CCID_READ_INS), [`OTP_READ_SLOT`](super::OTP_READ_SLOT) or
//! [`FIDO_READ_COMMAND`](super::FIDO_READ_COMMAND). The guide gives no `P1` or `P2` for `CCID`; the command line sends `00 00`, an inference
//! (`docs/sources.md`).

use super::InfoTag;
use crate::{Error, tlv};

/// A `USB` capability field as sent. The bytes stay raw: the guide lists the bit values but not the
/// byte order they are sent in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityBytes {
    /// One byte, as in the `YubiKey` 4.3.7 example of `yubico:get-device-info`.
    One(u8),
    /// Two bytes, as `yubico:set-device-info` lays the field out.
    Two([u8; 2]),
}

/// What a device reports. A field the answer did not carry is `None`.
///
/// The `NFC` capability fields are the two raw bytes; no page shows them any other width.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Applications the `USB` interface supports.
    pub supported_usb: Option<CapabilityBytes>,
    /// Applications enabled on `USB`.
    pub enabled_usb: Option<CapabilityBytes>,
    /// Applications the `NFC` interface supports.
    pub supported_nfc: Option<[u8; 2]>,
    /// Applications enabled on `NFC`.
    pub enabled_nfc: Option<[u8; 2]>,
    /// Serial number.
    pub serial: Option<u32>,
    /// Form-factor byte; see [`form_factor`](super::form_factor).
    pub form_factor: Option<u8>,
    /// Firmware version: major, minor, build.
    pub firmware: Option<[u8; 3]>,
    /// Auto-eject timeout in seconds.
    pub auto_eject_timeout: Option<u16>,
    /// Challenge-response timeout in seconds.
    pub challenge_response_timeout: Option<u8>,
    /// Device flag bits.
    pub device_flags: Option<u8>,
    /// Whether a configuration lock is set.
    pub locked: Option<bool>,
    /// The `iAP` detection byte; see [`InfoTag::IapDetection`]. The meaning is taken from the `U2F`
    /// read, so naming it in another read is an inference.
    pub iap_detection: Option<u8>,
    /// Entries whose tag is not named, in the order sent, and any `0x0f` entry that is not one byte.
    pub unknown: Vec<(u8, Vec<u8>)>,
}

fn set<T>(field: &mut Option<T>, tag: u8, value: Option<T>) -> Result<(), Error> {
    if field.is_some() {
        return Err(Error::DuplicateTag(tag));
    }
    *field = Some(value.ok_or(Error::BadValue(tag))?);
    Ok(())
}

impl DeviceInfo {
    /// Read the response data: one total-length byte, then the entries. The guide does not say
    /// whether the total counts itself; this reads it as the number of bytes that follow.
    ///
    /// # Errors
    ///
    /// When the total is wrong, an entry is cut short, a listed tag repeats, or a value has a width
    /// other than the documented one.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let (&total, mut rest) = data.split_first().ok_or(Error::Truncated)?;
        if usize::from(total) != rest.len() {
            return Err(Error::WrongTotal {
                declared: usize::from(total),
                actual: rest.len(),
            });
        }
        let mut info = Self::default();
        while !rest.is_empty() {
            let (tag, value) = tlv::next_full(&mut rest)?;
            let byte = <[u8; 1]>::try_from(value).ok().map(|b| b[0]);
            let pair = <[u8; 2]>::try_from(value).ok();
            let usb = pair
                .map(CapabilityBytes::Two)
                .or(byte.map(CapabilityBytes::One));
            let Some(known) = InfoTag::from_code(tag) else {
                info.unknown.push((tag, value.to_vec()));
                continue;
            };
            // The width of `0x0f` comes from another read, so another width is kept, not refused.
            if known == InfoTag::IapDetection && byte.is_none() {
                info.unknown.push((tag, value.to_vec()));
                continue;
            }
            match known {
                InfoTag::SupportedUsb => set(&mut info.supported_usb, tag, usb)?,
                InfoTag::EnabledUsb => set(&mut info.enabled_usb, tag, usb)?,
                InfoTag::SupportedNfc => set(&mut info.supported_nfc, tag, pair)?,
                InfoTag::EnabledNfc => set(&mut info.enabled_nfc, tag, pair)?,
                InfoTag::Serial => {
                    let serial = <[u8; 4]>::try_from(value).ok().map(u32::from_be_bytes);
                    set(&mut info.serial, tag, serial)?;
                }
                InfoTag::FormFactor => set(&mut info.form_factor, tag, byte)?,
                InfoTag::FirmwareVersion => {
                    set(&mut info.firmware, tag, <[u8; 3]>::try_from(value).ok())?;
                }
                InfoTag::AutoEjectTimeout => {
                    let seconds = pair.map(u16::from_be_bytes);
                    set(&mut info.auto_eject_timeout, tag, seconds)?;
                }
                InfoTag::ChallengeResponseTimeout => {
                    set(&mut info.challenge_response_timeout, tag, byte)?;
                }
                InfoTag::DeviceFlags => set(&mut info.device_flags, tag, byte)?,
                InfoTag::IapDetection => set(&mut info.iap_detection, tag, byte)?,
                InfoTag::Locked => {
                    let locked = byte.filter(|b| *b <= 1).map(|b| b == 1);
                    set(&mut info.locked, tag, locked)?;
                }
            }
        }
        Ok(info)
    }
}
