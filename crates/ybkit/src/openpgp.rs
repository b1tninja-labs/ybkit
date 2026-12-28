//! Yubico's additions to the `OpenPGP` card application: attestation and the user interaction
//! flags. Sources: `yubico:pgp-attestation` and `yubico:openpgp-enhancements`, and for the standard
//! commands that carry them `gnupg:openpgp-card` (version 3.4).
//!
//! Signing, deciphering, `PIN` handling and key management are standard card commands and are not
//! here. [`attestation`] reads the extensions of a statement certificate. Nothing here sends anything, and `VERIFY` with `PW1` or `PW3` is the caller's business.
//!
//! Attestation needs firmware 5.2. Touch caching needs 5.2.3.

pub mod attestation;
mod command;

pub(crate) use command::{GET_DATA, PUT_DATA, SELECT, SELECT_DATA};

pub use command::{
    attest, get_attestation_certificate, get_attestation_key_data, get_certificate,
    get_touch_policy, put_attestation_certificate, put_attestation_key_data, select,
    select_certificate, set_touch_policy,
};

use crate::Error;
use crate::codes::codes;

/// What selects the application: the significant bytes of its `AID`
/// (`openpgp-card§7.2.1`).
pub const AID: [u8; 6] = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];
/// `CLA` of the attestation instruction, which is not an `ISO` one.
pub const ATTEST_CLA: u8 = 0x80;
/// `INS` of the attestation instruction.
pub const ATTEST_INS: u8 = 0xfb;
/// The data object holding the certificate of the attestation key.
pub const ATTESTATION_CERTIFICATE: u8 = 0xfc;
/// The longest certificate that object takes.
pub const MAX_CERTIFICATE_LENGTH: usize = 2048;
/// The key ID of the attestation key.
pub const ATTESTATION_KEY_ID: u8 = 0x81;
/// The control reference template that addresses the attestation key for import and generation.
pub const ATTESTATION_KEY_CRT: [u8; 5] = [0xb6, 0x03, 0x84, 0x01, ATTESTATION_KEY_ID];
/// The status word for a command not allowed because a password was not checked
/// (`openpgp-card§7.9`).
pub const SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
/// The width of the two fingerprints of the attestation key (`openpgp-card§4.4.1`).
pub const FINGERPRINT_LENGTH: usize = 20;
/// The second byte of a user interaction flag: the card has a button.
const BUTTON: u8 = 0x20;

/// A key that can be attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestedKey {
    /// The signature key.
    Signature,
    /// The decryption key.
    Decryption,
    /// The authentication key.
    Authentication,
}

impl AttestedKey {
    /// `P1` of the attestation instruction.
    #[must_use]
    pub const fn p1(self) -> u8 {
        match self {
            Self::Signature => 1,
            Self::Decryption => 2,
            Self::Authentication => 3,
        }
    }

    /// Which occurrence of the cardholder certificate belongs to this key. The order is not that of
    /// [`Self::p1`].
    #[must_use]
    pub const fn certificate_occurrence(self) -> u8 {
        match self {
            Self::Authentication => 0,
            Self::Decryption => 1,
            Self::Signature => 2,
        }
    }
}

codes! {
    /// The data object of a user interaction flag, by what it guards.
    TouchTarget {
        /// Computing a signature.
        Signature = 0xd6,
        /// Deciphering.
        Decryption = 0xd7,
        /// Internal authentication.
        Authentication = 0xd8,
        /// The attestation key and instruction.
        Attestation = 0xd9,
    }
}

codes! {
    /// Whether an operation waits for a touch.
    TouchPolicy {
        /// No touch.
        Disabled = 0x00,
        /// A touch each time.
        Enabled = 0x01,
        /// A touch each time, and the flag cannot be changed short of a factory reset.
        Permanent = 0x02,
        /// A touch counts for up to 15 seconds.
        Cached = 0x03,
        /// Cached, and permanent.
        PermanentCached = 0x04,
    }
}

codes! {
    /// Data objects describing the attestation key (`pgp-attestation`; widths from
    /// `openpgp-card§4.4.1`).
    AttestationKeyData {
        /// Algorithm attributes.
        Algorithm = 0xda,
        /// Fingerprint of the key.
        Fingerprint = 0xdb,
        /// Fingerprint of its authority.
        CaFingerprint = 0xdc,
        /// When it was generated.
        GenerationDate = 0xdd,
    }
}

codes! {
    /// Where an attested key came from: the value of [`AttestationExtension::KeySource`].
    KeySource {
        /// Imported, which the page says is not permitted.
        Imported = 0x00,
        /// Generated on the device.
        Generated = 0x01,
    }
}

codes! {
    /// The last arc of each extension of an attestation statement, under [`ATTESTATION_OID_ARC`].
    /// The card holder can overwrite the name, fingerprint and date with `PW3`, so a verifier must
    /// not trust them.
    AttestationExtension {
        /// Cardholder name.
        CardholderName = 1,
        /// Where the key came from: 1 for generated on the device.
        KeySource = 2,
        /// Firmware version.
        Version = 3,
        /// Fingerprint of the attested key.
        Fingerprint = 4,
        /// When the attested key was generated.
        GenerationDate = 5,
        /// Signature counter.
        SignatureCounter = 6,
        /// Serial number of the device.
        SerialNumber = 7,
        /// The user interaction flag.
        TouchPolicy = 8,
        /// Form factor.
        FormFactor = 9,
        /// Present on a `FIPS` certified device.
        Fips = 10,
        /// Present on a `CSPN` certified device.
        Cspn = 11,
    }
}

/// The arc the extensions of an attestation statement sit under.
pub const ATTESTATION_OID_ARC: &str = "1.3.6.1.4.1.41482.5";

/// Read the generation date of the attestation key: seconds since 1970, big-endian. `None` for
/// zero, which means "not specified" (`openpgp-card§4.4.1`).
///
/// # Errors
///
/// When there are not four bytes.
pub fn parse_generation_date(data: &[u8]) -> Result<Option<u32>, Error> {
    <[u8; 4]>::try_from(data)
        .map(|bytes| Some(u32::from_be_bytes(bytes)).filter(|&seconds| seconds != 0))
        .map_err(|_| Error::BadValue(AttestationKeyData::GenerationDate.code()))
}

/// Read the two bytes of a user interaction flag.
///
/// # Errors
///
/// When there are not two bytes, or the first is no listed policy.
pub fn parse_touch_policy(target: TouchTarget, data: &[u8]) -> Result<TouchPolicy, Error> {
    let &[policy, _features] = data else {
        return Err(Error::BadValue(target.code()));
    };
    TouchPolicy::from_code(policy).ok_or(Error::BadValue(target.code()))
}
