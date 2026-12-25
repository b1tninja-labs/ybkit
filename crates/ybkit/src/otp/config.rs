//! The slot configuration structure and the command that writes it.
//!
//! The layout is `config_st` of `yubico:ykdef`, which covers hardware up to the `YubiKey` 4. The
//! table in `yubico:otp-configure-slot§Data: Configuration structure` (`SDK` manual) omits
//! `fixedSize` and so totals one byte less than the 52 that page sends; `ykdef` is followed.
//!
//! Both only name the `CRC` "`CRC16`". [`crc`] is the passcode's checksum, complemented and stored
//! low byte first, which reproduces the two bytes the example of
//! `yubico:otp-configure-slot§Examples` sends. No page says so in words, so the encoders still take
//! the function from the caller. The `HID` feature-report framing is not in anything read and is not built.

use std::fmt;

use super::Slot;
use crate::Command;
use crate::codes::codes;

/// Width of the fixed field.
pub const FIXED_LENGTH: usize = 16;
/// Width of the secret identity field.
pub const UID_LENGTH: usize = 6;
/// Width of the `AES` key field.
pub const KEY_LENGTH: usize = 16;
/// Width of the access code.
pub const ACCESS_CODE_LENGTH: usize = 6;
/// Length of the whole structure.
pub const CONFIG_LENGTH: usize = 52;
/// Length of what precedes the `CRC`.
pub const CRC_INPUT_LENGTH: usize = CONFIG_LENGTH - 2;
/// The `CRC` of a configuration, to pass to [`SlotConfig::encode`]. Verified against one vendor
/// example, not stated by any page. It says nothing about the `CRC` of a `HID` frame.
#[must_use]
pub fn crc(input: &[u8; CRC_INPUT_LENGTH]) -> [u8; 2] {
    (!super::checksum(input)).to_le_bytes()
}

/// `CCID`: `INS` of the configure command.
pub const CONFIGURE_INS: u8 = 0x01;

codes! {
    /// Bits of the extended flags byte. Each has one meaning in `ykdef`; which firmware honours it
    /// varies.
    ExtFlag {
        /// Serial number visible at startup with a button press.
        SerialButtonVisible = 0x01,
        /// Serial number visible in the `USB` `iSerial` field.
        SerialUsbVisible = 0x02,
        /// Serial number readable through the `API`.
        SerialApiVisible = 0x04,
        /// Use the numeric keypad for digits (2.3).
        UseNumericKeypad = 0x08,
        /// Fast trigger if only configuration 1 is set (2.3).
        FastTrigger = 0x10,
        /// Allow the configuration to be updated (2.3).
        AllowUpdate = 0x20,
        /// Dormant configuration (2.3).
        Dormant = 0x40,
        /// `LED` off when idle (2.4 and 3.1).
        LedInverted = 0x80,
    }
}

codes! {
    /// Bits of the ticket flags byte with one meaning in `ykdef`. `0x40` is left out: it is
    /// `OATH-HOTP` from 2.1 and challenge-response from 2.2, told apart by the configuration flags.
    TicketFlag {
        /// `TAB` before the first part.
        TabFirst = 0x01,
        /// `TAB` after the first part.
        AppendTab1 = 0x02,
        /// `TAB` after the second part.
        AppendTab2 = 0x04,
        /// Half a second of delay after the first part.
        AppendDelay1 = 0x08,
        /// Half a second of delay after the second part.
        AppendDelay2 = 0x10,
        /// Carriage return at the end.
        AppendCr = 0x20,
        /// Protect configuration 2 from update (`YubiKey` 2 and later).
        ProtectConfig2 = 0x80,
    }
}

codes! {
    /// Bits of the configuration flags byte with one meaning in `ykdef`. Every other bit means
    /// different things by hardware version or mode, so it is left out; write the raw byte.
    ConfigFlag {
        /// Send the reference string before the data.
        SendReference = 0x01,
        /// Allow a local update of a static password (`YubiKey` 2 and later).
        ManualUpdate = 0x80,
    }
}

/// The fixed field and the number of its bytes in use. Unused bytes are written as zero. `Debug`
/// shows only the length: in a static configuration these bytes are part of the password.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Fixed {
    bytes: [u8; FIXED_LENGTH],
    length: u8,
}

impl Fixed {
    /// `None` if `bytes` is longer than [`FIXED_LENGTH`].
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut fixed = [0; FIXED_LENGTH];
        fixed.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            bytes: fixed,
            length: u8::try_from(bytes.len()).ok()?,
        })
    }
}

impl fmt::Debug for Fixed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fixed({} bytes)", self.length)
    }
}

/// One slot's configuration, without the `CRC`. The two reserved bytes are always written as zero.
/// `Debug` never shows the identity, key or access code.
///
/// Nothing is checked about which flags go together. In `OATH-HOTP` use `ykdef` puts a 20-byte key
/// in `key` followed by the first four bytes of `uid`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SlotConfig {
    /// The fixed part.
    pub fixed: Fixed,
    /// Secret identity inside the ticket.
    pub uid: [u8; UID_LENGTH],
    /// `AES` key.
    pub key: [u8; KEY_LENGTH],
    /// The access code to store, needed to program the slot again.
    pub access_code: [u8; ACCESS_CODE_LENGTH],
    /// Extended flags, see [`ExtFlag`].
    pub ext_flags: u8,
    /// Ticket flags, see [`TicketFlag`].
    pub ticket_flags: u8,
    /// Configuration flags, see [`ConfigFlag`].
    pub config_flags: u8,
}

impl fmt::Debug for SlotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            fixed,
            uid: _,
            key: _,
            access_code: _,
            ext_flags,
            ticket_flags,
            config_flags,
        } = self;
        f.debug_struct("SlotConfig")
            .field("fixed", fixed)
            .field("uid", &"redacted")
            .field("key", &"redacted")
            .field("access_code", &"redacted")
            .field("ext_flags", ext_flags)
            .field("ticket_flags", ticket_flags)
            .field("config_flags", config_flags)
            .finish()
    }
}

impl SlotConfig {
    /// The 52 bytes, **holding the secrets in clear**. `crc` is given the bytes before the `CRC`
    /// field and returns that field's two bytes in wire order.
    #[must_use]
    pub fn encode(
        &self,
        crc: impl FnOnce(&[u8; CRC_INPUT_LENGTH]) -> [u8; 2],
    ) -> [u8; CONFIG_LENGTH] {
        let mut out = [0; CONFIG_LENGTH];
        let flags = [
            self.fixed.length,
            self.ext_flags,
            self.ticket_flags,
            self.config_flags,
        ];
        let fields: [&[u8]; 5] = [
            &self.fixed.bytes,
            &self.uid,
            &self.key,
            &self.access_code,
            &flags,
        ];
        let mut at = 0;
        for field in fields {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        let mut input = [0; CRC_INPUT_LENGTH];
        input.copy_from_slice(&out[..CRC_INPUT_LENGTH]);
        out[CRC_INPUT_LENGTH..].copy_from_slice(&crc(&input));
        out
    }
}

/// A slot that can be configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSlot {
    /// Slot 1, the short press.
    One,
    /// Slot 2, the long press (firmware 2 and later).
    Two,
}

impl ConfigSlot {
    /// The slot byte that writes this configuration.
    #[must_use]
    pub const fn slot(self) -> Slot {
        match self {
            Self::One => Slot::Config1,
            Self::Two => Slot::Config2,
        }
    }
}

/// The `CCID` command that writes a slot (`otp-configure-slot§Command APDU info`). Sending it
/// **overwrites whatever the slot holds**, keys included, and nothing can read the old one back.
///
/// `crc` is as for [`SlotConfig::encode`]. The manual says configuring over `USB` `CCID` is disabled
/// after firmware 5. How to present the access code of an already protected slot is not in anything
/// read, so it is not built. The command's `data` holds the secrets in clear; its `Debug` does not
/// show them.
#[must_use]
pub fn configure(
    slot: ConfigSlot,
    config: &SlotConfig,
    crc: impl FnOnce(&[u8; CRC_INPUT_LENGTH]) -> [u8; 2],
) -> Command {
    Command {
        cla: 0x00,
        ins: CONFIGURE_INS,
        p1: slot.slot().code(),
        p2: 0x00,
        data: config.encode(crc).to_vec(),
    }
}
