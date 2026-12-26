//! Management key authentication, the framing only (`yubico:piv-auth-mgmt`). It is `PIV`'s
//! authenticate command as Yubico documents it for the key in slot `9b`, `AES` keys included.
//! Nothing here holds a key or computes a challenge response; that is the caller's.
//!
//! Single authentication: [`request_challenge`], [`parse_challenge`], [`answer_challenge`].
//! Mutual authentication: [`request_mutual_challenge`], [`parse_mutual_challenge`],
//! [`answer_mutual_challenge`], [`parse_yubikey_response`].
//!
//! The page gives eight bytes for every challenge and response. `PIV`'s own examples of this
//! command use sixteen for `AES-128` (`nist:sp800-73pt2-5§A.1`, `§A.2`), see
//! [`ManagementKeyAlgorithm::challenge_length`]. No Yubico page states the width for an `AES` key,
//! so it is not enforced: a challenge is returned as long as the answer says, and a response is
//! framed as long as the caller gives it.
//!
//! No page read gives the management key a retry counter: a wrong response answers
//! [`AUTHENTICATE_FAILED`], and `GET METADATA` lists retries for the `PIN` and `PUK` only.

use super::{SLOT_MANAGEMENT_KEY, ber};
use crate::codes::codes;
use crate::{Command, Error};

/// `INS` of the authenticate command; `CLA` is zero.
pub const AUTHENTICATE_INS: u8 = 0x87;
/// The status word of a wrong response to a challenge.
pub const AUTHENTICATE_FAILED: u16 = 0x6982;

const TEMPLATE: u8 = 0x7c;
const WITNESS: u8 = 0x80;
const CHALLENGE: u8 = 0x81;
const RESPONSE: u8 = 0x82;

codes! {
    /// The algorithm of a management key, sent in `P1`. `AES` needs firmware 5.4.2.
    ManagementKeyAlgorithm {
        /// `Triple-DES`.
        TripleDes = 0x03,
        /// `AES-128`.
        Aes128 = 0x08,
        /// `AES-192`.
        Aes192 = 0x0a,
        /// `AES-256`.
        Aes256 = 0x0c,
    }
}

impl ManagementKeyAlgorithm {
    /// The bytes in a challenge and in its response: one block of the cipher.
    ///
    /// Eight for `Triple-DES` is what `yubico:piv-auth-mgmt` shows. Sixteen for `AES` is the
    /// block size of `nist:fips197§1`, and `nist:sp800-73pt2-5§A.1` shows it for `AES-128`. That a
    /// `YubiKey` does the same is an inference, for all three `AES` sizes.
    #[must_use]
    pub const fn challenge_length(self) -> usize {
        match self {
            Self::TripleDes => 8,
            Self::Aes128 | Self::Aes192 | Self::Aes256 => 16,
        }
    }
}

fn command(algorithm: ManagementKeyAlgorithm, entries: &[(u8, &[u8])]) -> Result<Command, Error> {
    let mut inner = Vec::new();
    for &(tag, value) in entries {
        ber::push(&mut inner, tag, value)?;
    }
    let mut data = Vec::new();
    ber::push(&mut data, TEMPLATE, &inner)?;
    Ok(Command {
        cla: 0x00,
        ins: AUTHENTICATE_INS,
        p1: algorithm.code(),
        p2: SLOT_MANAGEMENT_KEY,
        data,
    })
}

fn request(algorithm: ManagementKeyAlgorithm, tag: u8) -> Command {
    Command {
        cla: 0x00,
        ins: AUTHENTICATE_INS,
        p1: algorithm.code(),
        p2: SLOT_MANAGEMENT_KEY,
        data: vec![TEMPLATE, 2, tag, 0],
    }
}

/// Start single authentication: ask the device for a challenge.
#[must_use]
pub fn request_challenge(algorithm: ManagementKeyAlgorithm) -> Command {
    request(algorithm, CHALLENGE)
}

/// Start mutual authentication: ask the device for a challenge.
#[must_use]
pub fn request_mutual_challenge(algorithm: ManagementKeyAlgorithm) -> Command {
    request(algorithm, WITNESS)
}

/// Finish single authentication with the response the caller computed.
///
/// # Errors
///
/// When the response is too long to encode.
pub fn answer_challenge(
    algorithm: ManagementKeyAlgorithm,
    response: &[u8],
) -> Result<Command, Error> {
    command(algorithm, &[(RESPONSE, response)])
}

/// Continue mutual authentication: the response to the device's challenge, and a challenge of the
/// caller's for the device to answer.
///
/// # Errors
///
/// When a value is too long to encode.
pub fn answer_mutual_challenge(
    algorithm: ManagementKeyAlgorithm,
    response: &[u8],
    challenge: &[u8],
) -> Result<Command, Error> {
    command(
        algorithm,
        &[(WITNESS, response), (CHALLENGE, challenge), (RESPONSE, &[])],
    )
}

/// The one value of a template that holds one entry with the tag `expected`.
fn parse(mut data: &[u8], expected: u8) -> Result<&[u8], Error> {
    let (tag, mut inner) = ber::next(&mut data)?;
    if tag != TEMPLATE {
        return Err(Error::UnexpectedTag {
            expected: TEMPLATE,
            found: tag,
        });
    }
    if !data.is_empty() {
        return Err(Error::BadValue(TEMPLATE));
    }
    let (tag, value) = ber::next(&mut inner)?;
    if tag != expected {
        return Err(Error::UnexpectedTag {
            expected,
            found: tag,
        });
    }
    if !inner.is_empty() || value.is_empty() {
        return Err(Error::BadValue(expected));
    }
    Ok(value)
}

/// The device's challenge in single authentication.
///
/// # Errors
///
/// When the data is not one template holding one challenge.
pub fn parse_challenge(data: &[u8]) -> Result<&[u8], Error> {
    parse(data, CHALLENGE)
}

/// The device's challenge in mutual authentication.
///
/// # Errors
///
/// When the data is not one template holding one challenge.
pub fn parse_mutual_challenge(data: &[u8]) -> Result<&[u8], Error> {
    parse(data, WITNESS)
}

/// The device's response to the caller's challenge. The caller must verify it.
///
/// # Errors
///
/// When the data is not one template holding one response.
pub fn parse_yubikey_response(data: &[u8]) -> Result<&[u8], Error> {
    parse(data, RESPONSE)
}
