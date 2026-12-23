//! The commands to send (`yubico:ykoath`). Each is the header and data of an `ISO 7816-4` command;
//! how it travels (`CCID`, `NFC`) is the caller's business.

use std::fmt;
use std::num::NonZeroU64;

use super::{
    AID, Algorithm, FULL_RESPONSE_P2, Instruction, Kind, SELECT_INS, SELECT_P1,
    TRUNCATED_RESPONSE_P2, Tag,
};
use crate::{Error, tlv};

/// The longest credential name the specification allows.
pub const NAME_LIMIT: usize = 64;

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

/// Which form of the answer to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The whole `HMAC`.
    Full,
    /// The four bytes of `RFC 4226` dynamic truncation.
    Truncated,
}

impl Form {
    const fn p2(self) -> u8 {
        match self {
            Self::Full => FULL_RESPONSE_P2,
            Self::Truncated => TRUNCATED_RESPONSE_P2,
        }
    }
}

/// What a new credential counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    /// Time steps.
    Totp,
    /// A counter, optionally starting from the four bytes given. The specification does not say
    /// their order.
    Hotp {
        /// Initial moving factor.
        initial: Option<[u8; 4]>,
    },
}

/// A credential for [`put`]. It holds a key, so it has no `Debug`.
#[derive(Clone, Copy)]
pub struct Credential<'a> {
    /// Name, at most [`NAME_LIMIT`] bytes.
    pub name: &'a [u8],
    /// Hash.
    pub algorithm: Algorithm,
    /// Counter or time.
    pub factor: Factor,
    /// Digits in the code.
    pub digits: u8,
    /// The shared key.
    pub key: &'a [u8],
    /// Refuse challenges that do not increase.
    pub only_increasing: bool,
    /// Require a button press.
    pub require_touch: bool,
}

const fn command(ins: u8, p1: u8, p2: u8, data: Vec<u8>) -> Command {
    Command {
        cla: 0x00,
        ins,
        p1,
        p2,
        data,
    }
}

fn named(data: &mut Vec<u8>, name: &[u8]) -> Result<(), Error> {
    if name.len() > NAME_LIMIT {
        return Err(Error::NameTooLong(name.len()));
    }
    tlv::push(data, Tag::Name.code(), &[name])
}

/// Open the applet.
#[must_use]
pub fn select() -> Command {
    command(SELECT_INS, SELECT_P1, 0x00, AID.to_vec())
}

/// List the credentials.
#[must_use]
pub fn list() -> Command {
    command(Instruction::List.code(), 0x00, 0x00, Vec::new())
}

/// Fetch what did not fit. This is the applet's own instruction, not `ISO 7816` `GET RESPONSE`.
#[must_use]
pub fn send_remaining() -> Command {
    command(Instruction::SendRemaining.code(), 0x00, 0x00, Vec::new())
}

/// Calculate one credential over `challenge`.
///
/// # Errors
///
/// When the name is too long or the challenge cannot be encoded.
pub fn calculate(name: &[u8], challenge: &[u8], form: Form) -> Result<Command, Error> {
    let mut data = Vec::new();
    named(&mut data, name)?;
    tlv::push(&mut data, Tag::Challenge.code(), &[challenge])?;
    Ok(command(
        Instruction::Calculate.code(),
        0x00,
        form.p2(),
        data,
    ))
}

/// Calculate every credential over `challenge`.
///
/// # Errors
///
/// When the challenge cannot be encoded.
pub fn calculate_all(challenge: &[u8], form: Form) -> Result<Command, Error> {
    let mut data = Vec::new();
    tlv::push(&mut data, Tag::Challenge.code(), &[challenge])?;
    Ok(command(
        Instruction::CalculateAll.code(),
        0x00,
        form.p2(),
        data,
    ))
}

/// Add a credential, **overwriting** one of the same name.
///
/// # Errors
///
/// When the name or key is too long.
pub fn put(credential: &Credential<'_>) -> Result<Command, Error> {
    let mut data = Vec::new();
    named(&mut data, credential.name)?;
    let kind = match credential.factor {
        Factor::Totp => Kind::Totp,
        Factor::Hotp { .. } => Kind::Hotp,
    };
    let head = [kind.code() | credential.algorithm.code(), credential.digits];
    tlv::push(&mut data, Tag::Key.code(), &[&head, credential.key])?;
    let mut properties = 0;
    if credential.only_increasing {
        properties |= super::Property::OnlyIncreasing.code();
    }
    if credential.require_touch {
        properties |= super::Property::RequireTouch.code();
    }
    if properties != 0 {
        // The specification's table gives this entry a tag and a value and no length byte.
        data.extend_from_slice(&[Tag::Property.code(), properties]);
    }
    if let Factor::Hotp {
        initial: Some(initial),
    } = credential.factor
    {
        tlv::push(&mut data, Tag::Imf.code(), &[&initial])?;
    }
    Ok(command(Instruction::Put.code(), 0x00, 0x00, data))
}

/// `RFC 6238`'s time-step count `T` with `T0 = 0`, as eight bytes. The `OATH` specification does
/// not say what a time-based challenge holds; this is the standard's value.
#[must_use]
pub fn time_step(unix_seconds: u64, period: NonZeroU64) -> [u8; 8] {
    (unix_seconds / period).to_be_bytes()
}
