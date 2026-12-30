//! The `U2F` `PIN` of the `YubiKey` 4 `FIPS` series, as a whole `U2F` raw message.
//!
//! The command and its data are `yubico:u2f-set-pin` (`SDK` manual): `00 44 00 00`, then the new `PIN`'s
//! length, the current `PIN` if one is set, and the new one; 6 to 32 bytes each
//! (`yubico:u2f-commands`, "Set PIN"). The framing is `FIDO`'s: over `HID` every `U2F` raw message uses
//! extended length (`fido:u2f-hid-protocol-1.2§2`, `fido:u2f-raw-message-formats-1.2§3.1.3`), and it is
//! the data of `CTAPHID_MSG` ([`ctaphid::MSG`](crate::ctaphid::MSG)).
//!
//! **Three wrong current `PIN`s in a row block the `U2F` application.** Only a reset clears that, and a
//! reset ends `FIPS` mode for good (`yubico:u2f-fips-mode`).

/// The vendor instruction that sets or changes the `PIN`.
pub const SET_PIN_INS: u8 = 0x44;
/// The shortest `PIN`, in bytes.
pub const SHORTEST_PIN: usize = 6;
/// The longest `PIN`, in bytes.
pub const LONGEST_PIN: usize = 32;

/// The message that sets the first `PIN` (`current` is `None`) or changes it, **holding the `PIN`s in
/// clear**. No `Le`: no response data is expected. `None` unless each `PIN` is 6 to 32 bytes.
#[must_use]
pub fn set_pin(current: Option<&[u8]>, new: &[u8]) -> Option<Vec<u8>> {
    let fits = |pin: &[u8]| (SHORTEST_PIN..=LONGEST_PIN).contains(&pin.len());
    if !fits(new) || !current.is_none_or(fits) {
        return None;
    }
    let current = current.unwrap_or_default();
    let length = u16::try_from(1 + current.len() + new.len()).ok()?;
    // Allocated once, so that growing leaves no copy of a PIN behind.
    let mut message = Vec::with_capacity(7 + usize::from(length));
    message.extend([0x00, SET_PIN_INS, 0x00, 0x00, 0x00]);
    message.extend(length.to_be_bytes());
    message.push(u8::try_from(new.len()).ok()?);
    message.extend_from_slice(current);
    message.extend_from_slice(new);
    Some(message)
}
