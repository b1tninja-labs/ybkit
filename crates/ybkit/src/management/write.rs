//! The data of a configuration write (`config-reference§Writing Information`).
//!
//! Building a payload sends nothing. A caller that writes must also choose a write instruction
//! ([`CCID_WRITE_INS`](super::CCID_WRITE_INS) and its siblings); the read side never names one.
//! Reboot cannot be asked for, see [`WriteTag`].

use std::fmt;

use super::{LOCK_LENGTH, WriteTag};
use crate::{Error, tlv};

/// The settings to change. Only what is set is sent. `Debug` never shows a lock code.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WriteRequest {
    /// The complete set of applications to enable on `USB`, as the two bytes sent.
    pub enabled_usb: Option<[u8; 2]>,
    /// Auto-eject timeout in seconds.
    pub auto_eject_timeout: Option<u16>,
    /// Challenge-response timeout in seconds.
    pub challenge_response_timeout: Option<u8>,
    /// Device flag bits.
    pub device_flags: Option<u8>,
    /// The complete set of applications to enable on `NFC`, as the two bytes sent.
    pub enabled_nfc: Option<[u8; 2]>,
    /// A new configuration lock; all zero removes the lock.
    pub set_lock: Option<[u8; LOCK_LENGTH]>,
    /// The current lock, required when one is set.
    pub unlock: Option<[u8; LOCK_LENGTH]>,
}

impl fmt::Debug for WriteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |lock: &Option<[u8; LOCK_LENGTH]>| lock.map(|_| "redacted");
        f.debug_struct("WriteRequest")
            .field("enabled_usb", &self.enabled_usb)
            .field("auto_eject_timeout", &self.auto_eject_timeout)
            .field(
                "challenge_response_timeout",
                &self.challenge_response_timeout,
            )
            .field("device_flags", &self.device_flags)
            .field("enabled_nfc", &self.enabled_nfc)
            .field("set_lock", &redacted(&self.set_lock))
            .field("unlock", &redacted(&self.unlock))
            .finish()
    }
}

impl WriteRequest {
    /// One total-length byte, then the entries.
    ///
    /// # Errors
    ///
    /// Only if an entry could not be encoded, which the field types rule out.
    pub fn payload(&self) -> Result<Vec<u8>, Error> {
        // Room for every entry at once (at most 54 bytes and the total), so that growing leaves no
        // copy of a lock code behind. Wiping the payload is the caller's to do.
        let mut entries = Vec::with_capacity(64);
        let mut add = |tag: WriteTag, value: &[u8]| tlv::push(&mut entries, tag.code(), &[value]);
        if let Some(lock) = &self.unlock {
            add(WriteTag::Unlock, lock)?;
        }
        if let Some(bits) = &self.enabled_usb {
            add(WriteTag::EnabledUsb, bits)?;
        }
        if let Some(seconds) = self.auto_eject_timeout {
            add(WriteTag::AutoEjectTimeout, &seconds.to_be_bytes())?;
        }
        if let Some(seconds) = self.challenge_response_timeout {
            add(WriteTag::ChallengeResponseTimeout, &[seconds])?;
        }
        if let Some(flags) = self.device_flags {
            add(WriteTag::DeviceFlags, &[flags])?;
        }
        if let Some(bits) = &self.enabled_nfc {
            add(WriteTag::EnabledNfc, bits)?;
        }
        if let Some(lock) = &self.set_lock {
            add(WriteTag::SetLock, lock)?;
        }
        let total =
            u8::try_from(entries.len()).map_err(|_| Error::UnsupportedLength(entries.len()))?;
        entries.insert(0, total);
        Ok(entries)
    }
}
