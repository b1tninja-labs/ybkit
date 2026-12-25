//! Yubico's additions to `PIV`. Source: `yubico:piv-extensions`, read whole.
//!
//! Standard `PIV` commands and status words are not here: they belong to `cardkit`. The two
//! status words below are the ones Yubico's per-command pages give for its own commands.

pub mod attestation;
mod ber;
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

/// Key reference of the `PIN`, as `GET METADATA` takes it.
pub const SLOT_PIN: u8 = 0x80;
/// Key reference of the `PUK`.
pub const SLOT_PUK: u8 = 0x81;
/// Key reference of the management key.
pub const SLOT_MANAGEMENT_KEY: u8 = 0x9b;
/// The attestation key slot.
pub const SLOT_ATTESTATION: u8 = 0xf9;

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
