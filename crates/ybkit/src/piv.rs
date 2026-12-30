//! Yubico's additions to `PIV`. Source: `yubico:piv-extensions`, read whole.
//!
//! Of the standard `PIV` commands only `SELECT`, `CHANGE REFERENCE DATA` and `RESET RETRY COUNTER`
//! are here, from `NIST SP 800-73-5`; the rest, and the standard status words, belong to `cardkit`. The two
//! status words below are the ones Yubico's per-command pages give for its own commands. The one
//! exception is [`auth`]: management key authentication as Yubico's page gives it.

pub mod attestation;
pub mod auth;
pub(crate) mod ber;
pub mod command;
pub mod response;

use crate::codes::codes;

codes! {
    /// Vendor `INS` bytes (`piv-extensions§Instructions`). `CLA` is zero.
    Instruction {
        /// Sets a new management key.
        SetManagementKey = 0xff,
        /// Imports a private key.
        ImportAsymmetricKey = 0xfe,
        /// Reads the `PIV` application version.
        GetVersion = 0xfd,
        /// Resets to the default state; needs `PIN` and `PUK` both blocked.
        Reset = 0xfb,
        /// Sets the retry counts, and puts `PIN` and `PUK` back to their defaults.
        SetPinRetries = 0xfa,
        /// Attests a key generated on the device.
        Attest = 0xf9,
        /// Reads the serial number.
        GetSerial = 0xf8,
        /// Reads a slot's metadata.
        GetMetadata = 0xf7,
        /// Moves a key, or deletes one when `P1` is [`DELETE_KEY_P1`].
        MoveOrDeleteKey = 0xf6,
    }
}

/// `P1` of [`Instruction::SetManagementKey`].
pub const SET_MANAGEMENT_KEY_P1: u8 = 0xff;
/// `P2` of it: the new key needs no touch.
pub const SET_MANAGEMENT_KEY_P2_NO_TOUCH: u8 = 0xff;
/// `P2` of it: the new key needs a touch.
pub const SET_MANAGEMENT_KEY_P2_TOUCH: u8 = 0xfe;
/// `P2` of it: a touch is cached (`yubico:piv-set-mgmt-key`).
pub const SET_MANAGEMENT_KEY_P2_CACHED: u8 = 0xfd;
/// The status word when the management key has not authenticated (`yubico:piv-set-mgmt-key`).
pub const SET_MANAGEMENT_KEY_NOT_AUTHENTICATED: u16 = 0x6982;
/// The status word of a reset while `PIN` or `PUK` is not blocked (`yubico:piv-reset`).
pub const RESET_NOT_BLOCKED: u16 = 0x6985;

/// Whether using the management key needs a touch (`yubico:piv-set-mgmt-key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementKeyTouch {
    /// No touch.
    Never,
    /// A touch each time.
    Always,
    /// A touch is cached.
    Cached,
}

/// The algorithm byte its data starts with.
pub const SET_MANAGEMENT_KEY_ALGORITHM: u8 = 0x03;
/// The key length its data gives, in bytes.
pub const MANAGEMENT_KEY_LENGTH: usize = 24;
/// `P1` that makes [`Instruction::MoveOrDeleteKey`] a delete.
pub const DELETE_KEY_P1: u8 = 0xff;
/// `TLV` tag that sets the `PIN` policy on generate and import.
pub const PIN_POLICY_TAG: u8 = 0xaa;
/// `TLV` tag that sets the touch policy on generate and import.
pub const TOUCH_POLICY_TAG: u8 = 0xab;

/// What selects the application: its `AID` without the two version bytes
/// (`nist:sp800-73pt1-5§2.2`; `yubico:piv-reset` sends these nine).
pub const AID: [u8; 9] = [0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00];
/// `INS` of `SELECT` (`nist:sp800-73pt2-5§3.1.1`).
pub const SELECT_INS: u8 = 0xa4;
/// `INS` of `CHANGE REFERENCE DATA` (`nist:sp800-73pt2-5§3.2.2`).
pub const CHANGE_REFERENCE_INS: u8 = 0x24;
/// `INS` of `RESET RETRY COUNTER` (`nist:sp800-73pt2-5§3.2.3`).
pub const RESET_RETRY_INS: u8 = 0x2c;
/// The width of the `PIN` and `PUK` fields (`nist:sp800-73pt2-5§2.4.3`).
pub const PIN_FIELD_LENGTH: usize = 8;

/// The field a `PIN` of 6 to 8 characters travels in, filled out with `0xff`
/// (`nist:sp800-73pt2-5§2.4.3`). The standard allows decimal digits only; Yubico's `PIV` commands
/// page allows any `ASCII` character, and the printable ones are taken. `None` for anything else.
#[must_use]
pub fn pin_field(pin: &[u8]) -> Option<[u8; PIN_FIELD_LENGTH]> {
    if !(6..=PIN_FIELD_LENGTH).contains(&pin.len()) || !pin.iter().all(|&b| is_printable(b)) {
        return None;
    }
    let mut field = [0xff; PIN_FIELD_LENGTH];
    field[..pin.len()].copy_from_slice(pin);
    Some(field)
}

/// The field a `PUK` travels in: exactly eight bytes (`nist:sp800-73pt2-5§2.4.3`). Printable
/// `ASCII` only is taken here. Yubico's page speaks of 6 to 8 characters but no page read says how a
/// shorter one is filled out, so it is refused.
#[must_use]
pub fn puk_field(puk: &[u8]) -> Option<[u8; PIN_FIELD_LENGTH]> {
    let field = <[u8; PIN_FIELD_LENGTH]>::try_from(puk).ok()?;
    field.iter().all(|&b| is_printable(b)).then_some(field)
}

const fn is_printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

/// Key reference of the `PIN`, as `GET METADATA` takes it.
pub const SLOT_PIN: u8 = 0x80;
/// Key reference of the `PUK`.
pub const SLOT_PUK: u8 = 0x81;
/// Key reference of the management key.
pub const SLOT_MANAGEMENT_KEY: u8 = 0x9b;
/// The attestation key slot.
pub const SLOT_ATTESTATION: u8 = 0xf9;

/// Whether `ATTEST` can name `slot`: `9a`, `9c`, `9d`, `9e` and `82` to `95`
/// (`yubico:piv-commands`, "Create attestation statement"). The list in `yubico:piv-attest` differs:
/// it has `93` where `83` belongs; see `docs/sources.md`.
#[must_use]
pub const fn is_attestable_slot(slot: u8) -> bool {
    matches!(slot, 0x9a | 0x9c | 0x9d | 0x9e | 0x82..=0x95)
}

codes! {
    /// `PIN` policy values (`piv-extensions§PIN POLICY`).
    PinPolicy {
        /// The slot's own default.
        Default = 0x00,
        /// Never checked.
        Never = 0x01,
        /// Checked once per session.
        Once = 0x02,
        /// Verified before every operation.
        Always = 0x03,
    }
}

codes! {
    /// Touch policy values (`piv-extensions§TOUCH POLICY`).
    TouchPolicy {
        /// The slot's own default.
        Default = 0x00,
        /// Never required.
        Never = 0x01,
        /// Required for every operation.
        Always = 0x02,
        /// Remembered for 15 seconds (firmware 4.3 and later).
        Cached = 0x03,
    }
}

codes! {
    /// Tags of a `GET METADATA` response (`piv-extensions§GET METADATA`).
    MetadataTag {
        /// Key algorithm or type.
        Algorithm = 0x01,
        /// `PIN` and touch policy.
        Policy = 0x02,
        /// Imported or generated.
        Origin = 0x03,
        /// The public key.
        PublicKey = 0x04,
        /// Whether the `PIN` or key still has its default value.
        DefaultValue = 0x05,
        /// Retries left.
        Retries = 0x06,
    }
}

codes! {
    /// Values of [`MetadataTag::Algorithm`] (`yubico:piv-metadata`).
    KeyAlgorithm {
        /// The `PIN` or the `PUK`, which have none.
        PinOrPuk = 0xff,
        /// `Triple-DES`.
        TripleDes = 0x03,
        /// `AES-128`.
        Aes128 = 0x08,
        /// `AES-192`.
        Aes192 = 0x0a,
        /// `AES-256`.
        Aes256 = 0x0c,
        /// `RSA` 1024.
        Rsa1024 = 0x06,
        /// `RSA` 2048.
        Rsa2048 = 0x07,
        /// `RSA` 3072.
        Rsa3072 = 0x05,
        /// `RSA` 4096.
        Rsa4096 = 0x16,
        /// `ECC` P-256.
        EccP256 = 0x11,
        /// `ECC` P-384.
        EccP384 = 0x14,
    }
}

codes! {
    /// Values of [`MetadataTag::Origin`] (`yubico:piv-metadata`).
    Origin {
        /// Generated on the device.
        Generated = 0x01,
        /// Imported.
        Imported = 0x02,
    }
}

codes! {
    /// Tags of the key material in `IMPORT ASYMMETRIC KEY`.
    ImportTag {
        /// `RSA` prime `p`.
        P = 0x01,
        /// `RSA` prime `q`.
        Q = 0x02,
        /// `RSA` exponent `dP`.
        Dp = 0x03,
        /// `RSA` exponent `dQ`.
        Dq = 0x04,
        /// `RSA` coefficient `qInv`.
        Qinv = 0x05,
        /// The `EC` private scalar.
        S = 0x06,
    }
}
