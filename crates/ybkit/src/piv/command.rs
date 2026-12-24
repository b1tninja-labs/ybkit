//! The vendor commands to send (`yubico:piv-extensions`). Each is the header and data of a command
//! for the `PIV` application; selecting it, authenticating, and splitting long data for transport
//! are the caller's business. Nothing here sends anything.

use std::fmt;

use super::{
    DELETE_KEY_P1, ImportTag, Instruction, MANAGEMENT_KEY_LENGTH, PIN_POLICY_TAG, PinPolicy,
    SET_MANAGEMENT_KEY_ALGORITHM, SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_NO_TOUCH,
    SET_MANAGEMENT_KEY_P2_TOUCH, SLOT_ATTESTATION, SLOT_MANAGEMENT_KEY, TOUCH_POLICY_TAG,
    TouchPolicy, ber,
};
use crate::Error;

/// One command. `Debug` shows the header and the data length, never the data, which can hold a key.
#[derive(Clone, PartialEq, Eq)]
pub struct Command {
    /// Class byte.
    pub cla: u8,
    /// Instruction byte.
    pub ins: u8,
    /// First parameter.
    pub p1: u8,
    /// Second parameter.
    pub p2: u8,
    /// Command data.
    pub data: Vec<u8>,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            cla,
            ins,
            p1,
            p2,
            data,
        } = self;
        write!(
            f,
            "Command({cla:02x} {ins:02x} {p1:02x} {p2:02x}, {} bytes)",
            data.len()
        )
    }
}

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
/// authentication. `require_touch` is only available on `YubiKey` 4 and 5.
#[must_use]
pub fn set_management_key(key: &[u8; MANAGEMENT_KEY_LENGTH], require_touch: bool) -> Command {
    let mut data = vec![SET_MANAGEMENT_KEY_ALGORITHM, SLOT_MANAGEMENT_KEY, 24];
    data.extend_from_slice(key);
    let p2 = if require_touch {
        SET_MANAGEMENT_KEY_P2_TOUCH
    } else {
        SET_MANAGEMENT_KEY_P2_NO_TOUCH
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
/// `algorithm` is `PIV`'s algorithm byte; the page lists no values. A policy of `None` adds no
/// entry. Policies are only available on `YubiKey` 4 and 5.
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
    let mut data = Vec::new();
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

/// Ask for the version of the `PIV` implementation. The page does not give the answer's layout.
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
/// `slot`. The answer is the certificate itself. `YubiKey` 4.3 and 5.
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
