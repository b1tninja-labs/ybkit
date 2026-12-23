//! The `OATH` applet. Source: `yubico:ykoath` (the `YKOATH` protocol specification), read whole.

use crate::codes::codes;

pub mod command;
pub mod response;

/// The applet identifier sent with `SELECT` (`ykoath§SELECT INSTRUCTION`).
pub const AID: [u8; 7] = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];

/// `INS` of the ISO 7816-4 `SELECT` that opens the applet. It is the same byte as
/// [`Instruction::CalculateAll`]; `P1` tells them apart.
pub const SELECT_INS: u8 = 0xa4;
/// `P1` of that `SELECT`.
pub const SELECT_P1: u8 = 0x04;
/// `P1` of the reset command.
pub const RESET_P1: u8 = 0xde;
/// `P2` of the reset command.
pub const RESET_P2: u8 = 0xad;
/// `P2` of `CALCULATE` and `CALCULATE ALL` for a full response.
pub const FULL_RESPONSE_P2: u8 = 0x00;
/// `P2` of `CALCULATE` and `CALCULATE ALL` for a truncated response.
pub const TRUNCATED_RESPONSE_P2: u8 = 0x01;

codes! {
    /// `INS` bytes (`ykoath§Instructions`).
    Instruction {
        /// Adds or overwrites a credential.
        Put = 0x01,
        /// Deletes a credential.
        Delete = 0x02,
        /// Sets or removes the authentication code.
        SetCode = 0x03,
        /// Returns the applet to its just-installed state.
        Reset = 0x04,
        /// Lists credentials.
        List = 0xa1,
        /// Calculates one credential.
        Calculate = 0xa2,
        /// Mutual authentication.
        Validate = 0xa3,
        /// Calculates every credential.
        CalculateAll = 0xa4,
        /// Fetches what did not fit in the previous response.
        SendRemaining = 0xa5,
    }
}

impl Instruction {
    /// Whether the applet requires a successful `VALIDATE` first, once a code is set.
    #[must_use]
    pub const fn requires_auth(self) -> bool {
        !matches!(self, Self::Reset | Self::Validate)
    }
}

codes! {
    /// `TLV` tags in command and response data.
    Tag {
        /// A credential name.
        Name = 0x71,
        /// One entry of a `LIST` response.
        NameList = 0x72,
        /// A key.
        Key = 0x73,
        /// A challenge.
        Challenge = 0x74,
        /// A full response.
        Response = 0x75,
        /// A truncated response.
        TruncatedResponse = 0x76,
        /// `CALCULATE ALL`: an `HOTP` credential, so no response.
        NoResponse = 0x77,
        /// A credential property byte.
        Property = 0x78,
        /// The applet version.
        Version = 0x79,
        /// An initial moving factor (`HOTP` only).
        Imf = 0x7a,
        /// The authentication algorithm.
        Algorithm = 0x7b,
        /// `CALCULATE ALL`: the credential needs a touch, so no response.
        TouchRequired = 0x7c,
    }
}

codes! {
    /// The hash, the low four bits of an algorithm byte (`ykoath§ALGORITHMS`).
    Algorithm {
        /// `HMAC-SHA1`.
        HmacSha1 = 0x01,
        /// `HMAC-SHA256`.
        HmacSha256 = 0x02,
        /// `HMAC-SHA512`; needs firmware 4.3.1 or later.
        HmacSha512 = 0x03,
    }
}

codes! {
    /// The credential type, the high four bits of an algorithm byte (`ykoath§TYPES`).
    Kind {
        /// Counter-based (RFC 4226).
        Hotp = 0x10,
        /// Time-based (RFC 6238).
        Totp = 0x20,
    }
}

codes! {
    /// Bits of the property byte (`ykoath§PROPERTIES`).
    Property {
        /// Each challenge must be higher than the one before.
        OnlyIncreasing = 0x01,
        /// A button press is needed; firmware 4.2.4 or later.
        RequireTouch = 0x02,
    }
}

/// What a status word means. The same word means different things after different instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `0x9000`.
    Success,
    /// `0x61xx`: send `SEND REMAINING`. Holds the low byte.
    MoreData(u8),
    /// `0x6982`.
    AuthRequired,
    /// `0x6a80`.
    WrongSyntax,
    /// `0x6a84`.
    NoSpace,
    /// `0x6581`.
    GenericError,
    /// `0x6984` after `DELETE` or `CALCULATE`.
    NoSuchObject,
    /// `0x6984` after `SET CODE`.
    ResponseMismatch,
    /// `0x6984` after `VALIDATE`.
    AuthNotEnabled,
}

/// The meaning of `status_word` as the answer to `instruction`, or `None` if the specification's
/// response table for that instruction does not list it. `SEND REMAINING` has no table.
#[must_use]
pub const fn status(instruction: Instruction, status_word: u16) -> Option<Status> {
    use Instruction as I;
    let meaning = match (instruction, status_word) {
        (I::SendRemaining, _) => return None,
        (_, 0x9000) => Status::Success,
        (I::List | I::CalculateAll, 0x6100..=0x61ff) => {
            Status::MoreData(status_word.to_be_bytes()[1])
        }
        (I::Put | I::Delete | I::SetCode | I::List | I::Calculate | I::CalculateAll, 0x6982) => {
            Status::AuthRequired
        }
        (
            I::Put | I::Delete | I::SetCode | I::Calculate | I::Validate | I::CalculateAll,
            0x6a80,
        ) => Status::WrongSyntax,
        (I::Put, 0x6a84) => Status::NoSpace,
        (I::List | I::Calculate | I::Validate | I::CalculateAll, 0x6581) => Status::GenericError,
        (I::Delete | I::Calculate, 0x6984) => Status::NoSuchObject,
        (I::SetCode, 0x6984) => Status::ResponseMismatch,
        (I::Validate, 0x6984) => Status::AuthNotEnabled,
        _ => return None,
    };
    Some(meaning)
}
