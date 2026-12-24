//! The data that comes back (`yubico:ykoath`), once a `61xx` answer has been completed with
//! [`send_remaining`](super::command::send_remaining).

use super::{Algorithm, Kind, Tag};
use crate::{Error, tlv};

/// The answer to `SELECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// Applet version.
    pub version: Vec<u8>,
    /// The identifier the specification calls the name; it salts the authentication key.
    pub name: Vec<u8>,
    /// Present when a code is set and `VALIDATE` is needed.
    pub challenge: Option<Vec<u8>>,
    /// The authentication algorithm byte, when sent.
    pub algorithm: Option<u8>,
}

/// The answer to `VALIDATE`. `Debug` shows the length of the response, never its bytes.
///
/// The applet is not authenticated until the caller has compared `response` with its own `HMAC`
/// of the challenge it sent.
#[derive(Clone, PartialEq, Eq)]
pub struct Validated {
    /// The applet's response to the caller's challenge.
    pub response: Vec<u8>,
}

impl std::fmt::Debug for Validated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Validated({} bytes)", self.response.len())
    }
}

/// One credential in a `LIST` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Type in the high four bits, hash in the low four.
    pub type_and_hash: u8,
    /// Name.
    pub name: Vec<u8>,
}

impl Listed {
    /// Counter or time, if the byte names one.
    #[must_use]
    pub const fn kind(&self) -> Option<Kind> {
        Kind::from_code(self.type_and_hash & 0xf0)
    }

    /// Hash, if the byte names one.
    #[must_use]
    pub const fn algorithm(&self) -> Option<Algorithm> {
        Algorithm::from_code(self.type_and_hash & 0x0f)
    }
}

/// A calculated response. `Debug` does not show the bytes, which are a live one-time value.
#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    /// Whether these are the truncated four bytes.
    pub truncated: bool,
    /// Digits the code has.
    pub digits: u8,
    /// The response bytes.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Code(truncated: {}, {} digits)",
            self.truncated, self.digits
        )
    }
}

impl Code {
    /// The decimal code of a truncated response (`RFC 4226` section 5.3), zero-padded. `None` for a
    /// full response, or for a digit count outside 1 to 9.
    #[must_use]
    pub fn decimal(&self) -> Option<String> {
        if !self.truncated || !(1..=9).contains(&self.digits) {
            return None;
        }
        let word = u32::from_be_bytes(<[u8; 4]>::try_from(self.bytes.as_slice()).ok()?);
        let value = (word & 0x7fff_ffff) % 10_u32.pow(u32::from(self.digits));
        Some(format!("{value:0width$}", width = usize::from(self.digits)))
    }
}

/// `RFC 4226` dynamic truncation of an `HMAC-SHA1` value. Longer hashes are not offered: a reported,
/// undecided erratum bears on where their offset is read from.
#[must_use]
pub fn truncate_sha1(hmac: &[u8; 20]) -> [u8; 4] {
    let offset = usize::from(hmac[19] & 0x0f);
    [
        hmac[offset] & 0x7f,
        hmac[offset + 1],
        hmac[offset + 2],
        hmac[offset + 3],
    ]
}

/// One credential in a `CALCULATE ALL` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Counter-based: not calculated.
    Hotp {
        /// Digits the code has.
        digits: u8,
    },
    /// Needs a touch: not calculated.
    TouchRequired {
        /// Digits the code has.
        digits: u8,
    },
    /// Calculated.
    Calculated(Code),
}

/// Read the answer to `SELECT`.
///
/// # Errors
///
/// When an entry is missing, out of order, cut short or unexpected.
pub fn parse_select(mut data: &[u8]) -> Result<Selected, Error> {
    let version = tlv::expect(&mut data, Tag::Version.code())?.to_vec();
    let name = tlv::expect(&mut data, Tag::Name.code())?.to_vec();
    let mut challenge = None;
    let mut algorithm = None;
    while !data.is_empty() {
        let (tag, value) = tlv::next(&mut data)?;
        match Tag::from_code(tag) {
            Some(Tag::Challenge) if challenge.is_none() => challenge = Some(value.to_vec()),
            Some(Tag::Algorithm) if algorithm.is_none() => match value {
                [byte] => algorithm = Some(*byte),
                _ => return Err(Error::BadValue(tag)),
            },
            Some(Tag::Challenge | Tag::Algorithm) => return Err(Error::DuplicateTag(tag)),
            _ => return Err(Error::UnknownTag(tag)),
        }
    }
    Ok(Selected {
        version,
        name,
        challenge,
        algorithm,
    })
}

/// Read a `VALIDATE` answer.
///
/// # Errors
///
/// When the data is not exactly one non-empty response entry.
pub fn parse_validate(mut data: &[u8]) -> Result<Validated, Error> {
    let response = tlv::expect(&mut data, Tag::Response.code())?;
    if response.is_empty() || !data.is_empty() {
        return Err(Error::BadValue(Tag::Response.code()));
    }
    Ok(Validated {
        response: response.to_vec(),
    })
}

/// Read a `LIST` answer.
///
/// # Errors
///
/// When an entry is not a list entry or is cut short.
pub fn parse_list(mut data: &[u8]) -> Result<Vec<Listed>, Error> {
    let mut listed = Vec::new();
    while !data.is_empty() {
        let value = tlv::expect(&mut data, Tag::NameList.code())?;
        let (&type_and_hash, name) = value
            .split_first()
            .ok_or(Error::BadValue(Tag::NameList.code()))?;
        listed.push(Listed {
            type_and_hash,
            name: name.to_vec(),
        });
    }
    Ok(listed)
}

fn response(data: &mut &[u8]) -> Result<Outcome, Error> {
    let (tag, value) = tlv::next(data)?;
    let (&digits, bytes) = value.split_first().ok_or(Error::BadValue(tag))?;
    let calculated = |truncated| {
        Outcome::Calculated(Code {
            truncated,
            digits,
            bytes: bytes.to_vec(),
        })
    };
    match Tag::from_code(tag) {
        Some(Tag::Response) => Ok(calculated(false)),
        Some(Tag::TruncatedResponse) => Ok(calculated(true)),
        Some(Tag::NoResponse) if bytes.is_empty() => Ok(Outcome::Hotp { digits }),
        Some(Tag::TouchRequired) if bytes.is_empty() => Ok(Outcome::TouchRequired { digits }),
        Some(Tag::NoResponse | Tag::TouchRequired) => Err(Error::BadValue(tag)),
        _ => Err(Error::UnexpectedTag {
            expected: Tag::Response.code(),
            found: tag,
        }),
    }
}

/// Read a `CALCULATE` answer.
///
/// # Errors
///
/// When the data is not exactly one calculated response.
pub fn parse_calculate(mut data: &[u8]) -> Result<Code, Error> {
    let tag = data.first().copied().ok_or(Error::Truncated)?;
    let outcome = response(&mut data)?;
    match outcome {
        Outcome::Calculated(code) if data.is_empty() => Ok(code),
        _ => Err(Error::BadValue(tag)),
    }
}

/// Read a `CALCULATE ALL` answer: each name with what became of it.
///
/// # Errors
///
/// When a name has no response after it, or an entry is cut short or unexpected.
pub fn parse_calculate_all(mut data: &[u8]) -> Result<Vec<(Vec<u8>, Outcome)>, Error> {
    let mut all = Vec::new();
    while !data.is_empty() {
        let name = tlv::expect(&mut data, Tag::Name.code())?.to_vec();
        all.push((name, response(&mut data)?));
    }
    Ok(all)
}
