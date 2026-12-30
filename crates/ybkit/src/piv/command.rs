//! The vendor commands to send (`yubico:piv-extensions`). Each is the header and data of a command
//! for the `PIV` application; selecting it, authenticating, and splitting long data for transport
//! are the caller's business. Nothing here sends anything.

use super::{
    AID, CHANGE_REFERENCE_INS, DELETE_KEY_P1, ImportTag, Instruction, MANAGEMENT_KEY_LENGTH,
    ManagementKeyTouch, PIN_FIELD_LENGTH, PIN_POLICY_TAG, PinPolicy, RESET_RETRY_INS, SELECT_INS,
    SET_MANAGEMENT_KEY_ALGORITHM, SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_CACHED,
    SET_MANAGEMENT_KEY_P2_NO_TOUCH, SET_MANAGEMENT_KEY_P2_TOUCH, SLOT_ATTESTATION,
    SLOT_MANAGEMENT_KEY, SLOT_PIN, SLOT_PUK, TOUCH_POLICY_TAG, TouchPolicy, ber,
};
pub use crate::Command;
use crate::Error;

/// A private key for [`import_key`]. It is key material, so it has no `Debug`. The page gives no
/// widths or padding for the values; they are sent as given.
#[derive(Clone, Copy)]
pub enum PrivateKey<'a> {
    /// `RSA` in its `CRT` form.
    Rsa {
        /// Prime `p`.
        p: &'a [u8],
        /// Prime `q`.
        q: &'a [u8],
        /// Exponent `dP`.
        dp: &'a [u8],
        /// Exponent `dQ`.
        dq: &'a [u8],
        /// Coefficient `qInv`.
        qinv: &'a [u8],
    },
    /// Elliptic curve.
    Ec {
        /// The private scalar.
        s: &'a [u8],
    },
}

const fn command(instruction: Instruction, p1: u8, p2: u8, data: Vec<u8>) -> Command {
    Command {
        cla: 0x00,
        ins: instruction.code(),
        p1,
        p2,
        data,
    }
}

/// Replace the management key. **Overwrites** the current one. Needs management key
/// authentication. A touch requirement is only available on `YubiKey` 4 and 5. The key is sent as
/// `Triple-DES`. Firmware 5.4.2 and later also takes `AES` keys, but no page read gives the data of
/// this command for one, so that is not built.
#[must_use]
pub fn set_management_key(key: &[u8; MANAGEMENT_KEY_LENGTH], touch: ManagementKeyTouch) -> Command {
    let mut data = vec![SET_MANAGEMENT_KEY_ALGORITHM, SLOT_MANAGEMENT_KEY, 24];
    data.extend_from_slice(key);
    let p2 = match touch {
        ManagementKeyTouch::Never => SET_MANAGEMENT_KEY_P2_NO_TOUCH,
        ManagementKeyTouch::Always => SET_MANAGEMENT_KEY_P2_TOUCH,
        ManagementKeyTouch::Cached => SET_MANAGEMENT_KEY_P2_CACHED,
    };
    command(
        Instruction::SetManagementKey,
        SET_MANAGEMENT_KEY_P1,
        p2,
        data,
    )
}

/// Import a private key into `slot`, **overwriting** the key there. Importing into slot `f9`
/// replaces the factory attestation key, which cannot be brought back
/// (`yubico:piv-attestation§Implementation`). Needs management key authentication.
///
/// `algorithm` is `PIV`'s algorithm byte; the page lists no values. That the ones `GET METADATA`
/// reports ([`KeyAlgorithm`](super::KeyAlgorithm)) are the same is an inference. A policy of `None`
/// adds no entry. Policies are only available on `YubiKey` 4 and 5.
///
/// # Errors
///
/// When a value is longer than 65535 bytes.
pub fn import_key(
    slot: u8,
    algorithm: u8,
    key: &PrivateKey<'_>,
    pin_policy: Option<PinPolicy>,
    touch_policy: Option<TouchPolicy>,
) -> Result<Command, Error> {
    // Room for all of it at once, so that growing leaves no copy of the key behind: each value
    // with its tag and up to three bytes of length, and the two policies. Wiping the command's data
    // is the caller's to do.
    let room = match *key {
        PrivateKey::Rsa { p, q, dp, dq, qinv } => {
            [p, q, dp, dq, qinv].iter().map(|v| v.len() + 4).sum()
        }
        PrivateKey::Ec { s } => s.len() + 4,
    };
    let mut data = Vec::with_capacity(room + 2 * 3);
    match *key {
        PrivateKey::Rsa { p, q, dp, dq, qinv } => {
            for (tag, value) in [
                (ImportTag::P, p),
                (ImportTag::Q, q),
                (ImportTag::Dp, dp),
                (ImportTag::Dq, dq),
                (ImportTag::Qinv, qinv),
            ] {
                ber::push(&mut data, tag.code(), value)?;
            }
        }
        PrivateKey::Ec { s } => ber::push(&mut data, ImportTag::S.code(), s)?,
    }
    if let Some(policy) = pin_policy {
        ber::push(&mut data, PIN_POLICY_TAG, &[policy.code()])?;
    }
    if let Some(policy) = touch_policy {
        ber::push(&mut data, TOUCH_POLICY_TAG, &[policy.code()])?;
    }
    Ok(command(
        Instruction::ImportAsymmetricKey,
        algorithm,
        slot,
        data,
    ))
}

/// Ask for the version; read the answer with
/// [`parse_version`](super::response::parse_version).
#[must_use]
pub fn get_version() -> Command {
    command(Instruction::GetVersion, 0x00, 0x00, Vec::new())
}

/// Reset the application to its default state, **destroying** what it holds. The device accepts
/// this only when both `PIN` and `PUK` are blocked. The attestation key and certificate stay
/// (`yubico:piv-attestation§Implementation`).
#[must_use]
pub fn reset() -> Command {
    command(Instruction::Reset, 0x00, 0x00, Vec::new())
}

/// Set how many tries the `PIN` and `PUK` get. **Overwrites both `PIN` and `PUK` with their
/// default values.** Needs management key authentication and a verified `PIN`.
#[must_use]
pub fn set_pin_retries(pin_retries: u8, puk_retries: u8) -> Command {
    command(
        Instruction::SetPinRetries,
        pin_retries,
        puk_retries,
        Vec::new(),
    )
}

/// Ask for an attestation certificate, `DER` encoded `X.509`, for a key generated on the device in
/// `slot`. The answer is the certificate itself, which may take `GET RESPONSE` to fetch whole.
/// `YubiKey` 4.3 and 5. The device signs a new certificate with the key in slot `f9` each time.
/// [`is_attestable_slot`](super::is_attestable_slot) says which slots the pages list; this does not
/// check.
#[must_use]
pub fn attest(slot: u8) -> Command {
    command(Instruction::Attest, slot, 0x00, Vec::new())
}

/// Ask for the serial number; read it with
/// [`parse_serial`](super::response::parse_serial). `YubiKey` 5.
#[must_use]
pub fn get_serial() -> Command {
    command(Instruction::GetSerial, 0x00, 0x00, Vec::new())
}

/// Ask about a slot, or the `PIN`, `PUK` or management key; read the answer with
/// [`parse_metadata`](super::response::parse_metadata). `YubiKey` 5.3.
#[must_use]
pub fn get_metadata(slot: u8) -> Command {
    command(Instruction::GetMetadata, 0x00, slot, Vec::new())
}

/// Move the key in `from` to `to`. It leaves `from`; the page does not say what happens to a key
/// already in `to`, so treat it as **overwritten**. `YubiKey` 5.7.
///
/// `None` when either slot is `f9`, which the page excludes, when the two are the same, or when
/// `to` is `ff`, which would make this a delete.
#[must_use]
pub fn move_key(from: u8, to: u8) -> Option<Command> {
    let refused =
        from == SLOT_ATTESTATION || to == SLOT_ATTESTATION || to == DELETE_KEY_P1 || from == to;
    (!refused).then(|| command(Instruction::MoveOrDeleteKey, to, from, Vec::new()))
}

/// **Destroy** the key in `slot`. Slot `f9`, the attestation key, is accepted, and a factory
/// attestation key cannot be brought back. `YubiKey` 5.7.
#[must_use]
pub fn delete_key(slot: u8) -> Command {
    command(
        Instruction::MoveOrDeleteKey,
        DELETE_KEY_P1,
        slot,
        Vec::new(),
    )
}

/// Select the application (`nist:sp800-73pt2-5§3.1.1`). The standard's command also asks for the
/// answer with a zero `Le`, which the sender adds.
#[must_use]
pub fn select() -> Command {
    Command {
        cla: 0x00,
        ins: SELECT_INS,
        p1: 0x04,
        p2: 0x00,
        data: AID.to_vec(),
    }
}

fn two_fields(
    ins: u8,
    p2: u8,
    first: [u8; PIN_FIELD_LENGTH],
    second: [u8; PIN_FIELD_LENGTH],
) -> Command {
    Command {
        cla: 0x00,
        ins,
        p1: 0x00,
        p2,
        data: [first, second].concat(),
    }
}

/// Replace the `PIN` (`nist:sp800-73pt2-5§3.2.2`). **A wrong `current` uses up a try.** Make the
/// fields with [`pin_field`](super::pin_field).
#[must_use]
pub fn change_pin(current: &[u8; PIN_FIELD_LENGTH], new: &[u8; PIN_FIELD_LENGTH]) -> Command {
    two_fields(CHANGE_REFERENCE_INS, SLOT_PIN, *current, *new)
}

/// Replace the `PUK` (`nist:sp800-73pt2-5§3.2.2`). **A wrong `current` uses up a try.** Make the
/// fields with [`puk_field`](super::puk_field).
#[must_use]
pub fn change_puk(current: &[u8; PIN_FIELD_LENGTH], new: &[u8; PIN_FIELD_LENGTH]) -> Command {
    two_fields(CHANGE_REFERENCE_INS, SLOT_PUK, *current, *new)
}

/// Set a new `PIN` and give it its tries back, with the `PUK` (`nist:sp800-73pt2-5§3.2.3`). **A
/// wrong `puk` uses up one of the `PUK`'s tries.**
#[must_use]
pub fn unblock_pin(puk: &[u8; PIN_FIELD_LENGTH], new_pin: &[u8; PIN_FIELD_LENGTH]) -> Command {
    two_fields(RESET_RETRY_INS, SLOT_PIN, *puk, *new_pin)
}
