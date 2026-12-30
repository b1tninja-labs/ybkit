//! Commands on a slot: write, update, delete, swap and the `NDEF` record, with the access code a
//! protected slot wants.
//!
//! Each is `00 01 P1 00`, told apart by the slot byte (`yubico:otp-commands§Commands`, `ykdef`'s
//! `SLOT_*`). The current access code goes after the 52 bytes of the configuration
//! (`yubico:otp-api-slot-configure-base`: size 58, `CurrentAccessCodeOffset` 52).

use super::Slot;
use super::config::{
    ACCESS_CODE_LENGTH, CONFIG_LENGTH, CONFIGURE_INS, CRC_INPUT_LENGTH, ConfigSlot, SlotConfig,
};
use crate::Command;

/// The data bytes of an `NDEF` record (`ykdef`'s `NDEF_DATA_SIZE`).
pub const NDEF_DATA_LENGTH: usize = 54;
/// The record type of a `URI`, which `yubico:otp-program-ndef` says to leave.
pub const NDEF_URI_TYPE: u8 = 0x55;
/// The `URI` prefixes with a known identifier code. `02` is stated by `yubico:otp-ndef`; **`04` is
/// inferred** from the example of `yubico:otp-read-ndef`.
const URI_PREFIXES: [(&str, u8); 2] = [("https://www.", 0x02), ("https://", 0x04)];

/// A current access code.
pub type AccessCode = [u8; ACCESS_CODE_LENGTH];

fn command(slot: Slot, data: Vec<u8>) -> Command {
    Command {
        cla: 0x00,
        ins: CONFIGURE_INS,
        p1: slot.code(),
        p2: 0x00,
        data,
    }
}

/// The configuration and, for a protected slot, its code. Allocated once: both can hold secrets.
fn body(config: &[u8; CONFIG_LENGTH], current: Option<&AccessCode>) -> Vec<u8> {
    let mut data = Vec::with_capacity(CONFIG_LENGTH + ACCESS_CODE_LENGTH);
    data.extend_from_slice(config);
    if let Some(code) = current {
        data.extend_from_slice(code);
    }
    data
}

/// Write a slot, **overwriting** what it holds. With `current` `None` this is
/// [`configure`](super::config::configure).
#[must_use]
pub fn write(
    slot: ConfigSlot,
    config: &SlotConfig,
    crc: impl FnOnce(&[u8; CRC_INPUT_LENGTH]) -> [u8; 2],
    current: Option<&AccessCode>,
) -> Command {
    command(slot.slot(), body(&config.encode(crc), current))
}

/// Change the flags and access code of a slot that allows it, keeping its secret
/// (`yubico:otp-update-slot`, firmware 2.3). The fixed part, identity and key of `config` must be
/// empty. The layout is `ykdef`'s: the page omits the fixed size and calls the configuration flags
/// two bytes.
#[must_use]
pub fn update(
    slot: ConfigSlot,
    config: &SlotConfig,
    crc: impl FnOnce(&[u8; CRC_INPUT_LENGTH]) -> [u8; 2],
    current: Option<&AccessCode>,
) -> Command {
    let p1 = match slot {
        ConfigSlot::One => Slot::Update1,
        ConfigSlot::Two => Slot::Update2,
    };
    command(p1, body(&config.encode(crc), current))
}

/// **Erase a slot.** `yubico:otp-api-delete-slot` calls it an empty configuration write, but for
/// the access code. **That the 52 bytes, `CRC` included, are all zero and that `P1` is the write's
/// are inferred.**
#[must_use]
pub fn delete(slot: ConfigSlot, current: Option<&AccessCode>) -> Command {
    command(slot.slot(), body(&[0; CONFIG_LENGTH], current))
}

/// Exchange the two slots (`yubico:otp-swap-slots`, firmware 2.3.2).
#[must_use]
pub fn swap() -> Command {
    command(Slot::Swap, Vec::new())
}

/// Point the `NFC` tag at a slot, its one-time password to follow `uri`
/// (`yubico:otp-program-ndef`, `ykdef`'s `ndef_st`). The access code field is zero. `None` unless
/// `uri` starts with `https://` and the rest is 1 to 53 bytes.
#[must_use]
pub fn ndef(slot: ConfigSlot, uri: &str) -> Option<Command> {
    let p1 = match slot {
        ConfigSlot::One => Slot::Ndef1,
        ConfigSlot::Two => Slot::Ndef2,
    };
    let (rest, identifier) = URI_PREFIXES
        .iter()
        .find_map(|&(prefix, code)| Some((uri.strip_prefix(prefix)?, code)))?;
    if rest.is_empty() || rest.len() >= NDEF_DATA_LENGTH {
        return None;
    }
    let mut data = vec![
        u8::try_from(rest.len() + 1).ok()?,
        NDEF_URI_TYPE,
        identifier,
    ];
    data.extend_from_slice(rest.as_bytes());
    data.resize(2 + NDEF_DATA_LENGTH + ACCESS_CODE_LENGTH, 0);
    Some(command(p1, data))
}
