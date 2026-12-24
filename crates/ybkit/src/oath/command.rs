//! The commands to send (`yubico:ykoath`). Each is the header and data of an `ISO 7816-4` command;
//! how it travels (`CCID`, `NFC`) is the caller's business.

use std::fmt;
use std::num::NonZeroU64;

use super::{
    AID, Algorithm, FULL_RESPONSE_P2, Instruction, Kind, RESET_P1, RESET_P2, SELECT_INS, SELECT_P1,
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

/// Answer the challenge from `SELECT` and challenge the applet in turn (`ykoath§VALIDATE
/// INSTRUCTION`). `response` is the caller's `HMAC` of the `SELECT` challenge with the
/// authentication key; `challenge` is the caller's own, new one. Read the answer with
/// [`parse_validate`](super::response::parse_validate).
///
/// # Errors
///
/// When the response or challenge is too long.
pub fn validate(response: &[u8], challenge: &[u8]) -> Result<Command, Error> {
    let mut data = Vec::new();
    tlv::push(&mut data, Tag::Response.code(), &[response])?;
    tlv::push(&mut data, Tag::Challenge.code(), &[challenge])?;
    Ok(command(Instruction::Validate.code(), 0x00, 0x00, data))
}

/// Set the authentication code, **replacing** any code already set (`ykoath§SET CODE
/// INSTRUCTION`). If the password behind `key` is lost, the specification offers no command but
/// [`reset`] that works without it, and that destroys every credential.
///
/// `key` is derived by the caller: the specification expects the `UTF-8` password through 1000
/// rounds of `PBKDF2`, salted with the name from `SELECT`, of which 16 bytes are used. `response`
/// is the caller's `HMAC` of `challenge` with `key` under `algorithm`, by which the applet checks
/// that both sides calculate alike.
///
/// # Errors
///
/// When the response is too long.
pub fn set_code(
    algorithm: Algorithm,
    key: &[u8; 16],
    challenge: &[u8; 8],
    response: &[u8],
) -> Result<Command, Error> {
    let mut data = Vec::new();
    tlv::push(&mut data, Tag::Key.code(), &[&[algorithm.code()], key])?;
    tlv::push(&mut data, Tag::Challenge.code(), &[challenge])?;
    tlv::push(&mut data, Tag::Response.code(), &[response])?;
    Ok(command(Instruction::SetCode.code(), 0x00, 0x00, data))
}

/// Remove the authentication code: **the code is destroyed** and the applet no longer asks for it.
///
/// The specification says only that sending length 0 removes authentication, not which length.
/// This reads it as a key entry of length 0; that has not been checked against a device.
#[must_use]
pub fn remove_code() -> Command {
    let data = vec![Tag::Key.code(), 0];
    command(Instruction::SetCode.code(), 0x00, 0x00, data)
}

/// Delete a credential. **Its key is destroyed** (`ykoath§DELETE INSTRUCTION`).
///
/// # Errors
///
/// When the name is over [`NAME_LIMIT`], the limit the specification gives for `PUT`.
pub fn delete(name: &[u8]) -> Result<Command, Error> {
    let mut data = Vec::new();
    named(&mut data, name)?;
    Ok(command(Instruction::Delete.code(), 0x00, 0x00, data))
}

/// Return the applet to its just-installed state (`ykoath§RESET INSTRUCTION`). **This destroys
/// every `OATH` credential and the authentication code**, and the applet does not require
/// `VALIDATE` for it: nothing but the caller stands between this command and the loss.
#[must_use]
pub fn reset() -> Command {
    command(Instruction::Reset.code(), RESET_P1, RESET_P2, Vec::new())
}

/// `RFC 6238`'s time-step count `T` with `T0 = 0`, as eight bytes. The `OATH` specification does
/// not say what a time-based challenge holds; this is the standard's value.
#[must_use]
pub fn time_step(unix_seconds: u64, period: NonZeroU64) -> [u8; 8] {
    (unix_seconds / period).to_be_bytes()
}
