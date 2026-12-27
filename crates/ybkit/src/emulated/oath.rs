//! The `OATH` applet of the emulated device (`yubico:ykoath`). No code can be set, so no command
//! needs `VALIDATE`.

use super::{Emulated, NAME, Refusal, Response, SUCCESS};
use crate::oath::command::{Command, NAME_LIMIT};
use crate::oath::response::truncate_sha1;
use crate::oath::{
    AID, Algorithm, FULL_RESPONSE_P2, Instruction, Kind, Property, RESET_P1, RESET_P2, SELECT_INS,
    SELECT_P1, TRUNCATED_RESPONSE_P2, Tag,
};
use crate::{Error, tlv};

const NO_SUCH_OBJECT: u16 = 0x6984;
const AUTH_NOT_ENABLED: u16 = 0x6984;
const WRONG_SYNTAX: u16 = 0x6a80;
const MORE_DATA: u16 = 0x6100;

/// A stored credential. It holds a key, so it has no `Debug`. The `HOTP` initial counter is not
/// kept, since no counter-based code is calculated.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Credential {
    name: Vec<u8>,
    kind: Kind,
    algorithm: Algorithm,
    digits: u8,
    key: Vec<u8>,
    only_increasing: bool,
    require_touch: bool,
}

/// Why a command got no data: a documented status word, or a refusal.
enum Stop {
    Status(u16),
    Refused(Refusal),
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        match error {
            Error::UnsupportedLength(_) => Self::Refused(Refusal::Length),
            _ => Self::Status(WRONG_SYNTAX),
        }
    }
}

const fn end(data: &[u8]) -> Result<(), Stop> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(Stop::Status(WRONG_SYNTAX))
    }
}

/// Refuse anything but the documented parameters.
fn parameters(command: &Command, p1: u8, p2: u8) -> Result<(), Stop> {
    if (command.p1, command.p2) == (p1, p2) {
        Ok(())
    } else {
        Err(Refusal::Form.into())
    }
}

/// `true` for a truncated response.
fn form(command: &Command) -> Result<bool, Stop> {
    match (command.p1, command.p2) {
        (0, FULL_RESPONSE_P2) => Ok(false),
        (0, TRUNCATED_RESPONSE_P2) => Ok(true),
        _ => Err(Refusal::Form.into()),
    }
}

fn entry(out: &mut Vec<u8>, tag: Tag, parts: &[&[u8]]) -> Result<(), Stop> {
    Ok(tlv::push(out, tag.code(), parts)?)
}

fn credential(mut data: &[u8], firmware: [u8; 3]) -> Result<Credential, Stop> {
    let name = tlv::expect(&mut data, Tag::Name.code())?;
    let key = tlv::expect(&mut data, Tag::Key.code())?;
    let [head, digits, key @ ..] = key else {
        return Err(Stop::Status(WRONG_SYNTAX));
    };
    let mut properties = 0;
    // A tag and a value with no length byte, as the table lays it out.
    if let [tag, value, rest @ ..] = data {
        if *tag == Tag::Property.code() {
            properties = *value;
            data = rest;
        }
    }
    let mut initial = false;
    if !data.is_empty() {
        let value = tlv::expect(&mut data, Tag::Imf.code())?;
        if value.len() != 4 {
            return Err(Stop::Status(WRONG_SYNTAX));
        }
        initial = true;
    }
    end(data)?;

    let kind = Kind::from_code(head & 0xf0).ok_or(Refusal::Credential)?;
    let algorithm = Algorithm::from_code(head & 0x0f).ok_or(Refusal::Credential)?;
    let known = Property::OnlyIncreasing.code() | Property::RequireTouch.code();
    if name.is_empty()
        || name.len() > NAME_LIMIT
        || key.is_empty()
        || properties & !known != 0
        || (initial && kind != Kind::Hotp)
    {
        return Err(Refusal::Credential.into());
    }
    let require_touch = properties & Property::RequireTouch.code() != 0;
    if (require_touch && firmware < [4, 2, 4])
        || (algorithm == Algorithm::HmacSha512 && firmware < [4, 3, 1])
    {
        return Err(Refusal::Firmware.into());
    }
    Ok(Credential {
        name: name.to_vec(),
        kind,
        algorithm,
        digits: *digits,
        key: key.to_vec(),
        only_increasing: properties & Property::OnlyIncreasing.code() != 0,
        require_touch,
    })
}

impl<H: Fn(Algorithm, &[u8], &[u8]) -> Vec<u8>> Emulated<H> {
    /// Answer a command sent to the `OATH` applet. `SELECT` it first.
    ///
    /// # Errors
    ///
    /// Where nothing read says what a device does; see [`Refusal`]. Nothing changes then.
    pub fn oath(&mut self, command: &Command) -> Result<Response, Refusal> {
        match self.answer(command) {
            Ok(data) if (command.ins, command.p1) == (SELECT_INS, SELECT_P1) => {
                self.pending.clear();
                Ok(Response::new(data, SUCCESS))
            }
            Ok(data) => Ok(self.part(command.ins, data)),
            Err(Stop::Status(status)) => {
                self.pending.clear();
                Ok(Response::status(status))
            }
            Err(Stop::Refused(refusal)) => Err(refusal),
        }
    }

    /// The first part of `data`, keeping the rest for `SEND REMAINING`.
    fn part(&mut self, ins: u8, mut data: Vec<u8>) -> Response {
        let splits = [
            Instruction::List,
            Instruction::CalculateAll,
            Instruction::SendRemaining,
        ]
        .iter()
        .any(|i| i.code() == ins);
        self.pending = match self.split {
            Some(limit) if splits && data.len() > limit.get() => data.split_off(limit.get()),
            _ => Vec::new(),
        };
        let status = if self.pending.is_empty() {
            SUCCESS
        } else {
            MORE_DATA
        };
        Response::new(data, status)
    }

    fn answer(&mut self, command: &Command) -> Result<Vec<u8>, Stop> {
        if command.cla != 0 {
            return Err(Refusal::Form.into());
        }
        if (command.ins, command.p1) == (SELECT_INS, SELECT_P1) {
            return self.select(command);
        }
        if !self.selected {
            return Err(Refusal::NotSelected.into());
        }
        let instruction =
            Instruction::from_code(command.ins).ok_or(Refusal::Instruction(command.ins))?;
        match instruction {
            Instruction::Put => {
                parameters(command, 0, 0)?;
                self.put(&command.data)
            }
            Instruction::Delete => {
                parameters(command, 0, 0)?;
                self.delete(&command.data)
            }
            Instruction::Reset => {
                parameters(command, RESET_P1, RESET_P2)?;
                if !command.data.is_empty() {
                    return Err(Refusal::Form.into());
                }
                self.state.credentials.clear();
                Ok(Vec::new())
            }
            Instruction::List => {
                parameters(command, 0, 0)?;
                if !command.data.is_empty() {
                    return Err(Refusal::Form.into());
                }
                self.list()
            }
            Instruction::Calculate => self.calculate(command),
            Instruction::CalculateAll => self.calculate_all(command),
            Instruction::Validate => {
                parameters(command, 0, 0)?;
                let mut data = command.data.as_slice();
                tlv::expect(&mut data, Tag::Response.code())?;
                tlv::expect(&mut data, Tag::Challenge.code())?;
                end(data)?;
                Err(Stop::Status(AUTH_NOT_ENABLED))
            }
            Instruction::SetCode => Err(Refusal::SetCode.into()),
            Instruction::SendRemaining => {
                parameters(command, 0, 0)?;
                if !command.data.is_empty() || self.pending.is_empty() {
                    return Err(Refusal::SendRemaining.into());
                }
                Ok(std::mem::take(&mut self.pending))
            }
        }
    }

    fn select(&mut self, command: &Command) -> Result<Vec<u8>, Stop> {
        if command.p2 != 0 || command.data != AID {
            return Err(Refusal::Form.into());
        }
        let mut out = Vec::new();
        entry(&mut out, Tag::Version, &[&self.state.settings.firmware])?;
        entry(&mut out, Tag::Name, &[NAME])?;
        self.selected = true;
        Ok(out)
    }

    fn position(&self, name: &[u8]) -> Option<usize> {
        self.state.credentials.iter().position(|c| c.name == name)
    }

    fn put(&mut self, data: &[u8]) -> Result<Vec<u8>, Stop> {
        let new = credential(data, self.state.settings.firmware)?;
        match self.position(&new.name) {
            Some(at) => self.state.credentials[at] = new,
            None => self.state.credentials.push(new),
        }
        Ok(Vec::new())
    }

    fn delete(&mut self, mut data: &[u8]) -> Result<Vec<u8>, Stop> {
        let name = tlv::expect(&mut data, Tag::Name.code())?;
        end(data)?;
        let at = self.position(name).ok_or(Stop::Status(NO_SUCH_OBJECT))?;
        self.state.credentials.remove(at);
        Ok(Vec::new())
    }

    fn list(&self) -> Result<Vec<u8>, Stop> {
        let mut out = Vec::new();
        for c in &self.state.credentials {
            let head = [c.kind.code() | c.algorithm.code()];
            entry(&mut out, Tag::NameList, &[&head, &c.name])?;
        }
        Ok(out)
    }

    fn calculate(&self, command: &Command) -> Result<Vec<u8>, Stop> {
        let truncated = form(command)?;
        let mut data = command.data.as_slice();
        let name = tlv::expect(&mut data, Tag::Name.code())?;
        let challenge = tlv::expect(&mut data, Tag::Challenge.code())?;
        end(data)?;
        let at = self.position(name).ok_or(Stop::Status(NO_SUCH_OBJECT))?;
        let c = &self.state.credentials[at];
        if c.kind == Kind::Hotp {
            return Err(Refusal::HotpCalculate.into());
        }
        if c.require_touch {
            return Err(Refusal::TouchCalculate.into());
        }
        let mut out = Vec::new();
        self.response(&mut out, c, challenge, truncated)?;
        Ok(out)
    }

    fn calculate_all(&self, command: &Command) -> Result<Vec<u8>, Stop> {
        let truncated = form(command)?;
        let mut data = command.data.as_slice();
        let challenge = tlv::expect(&mut data, Tag::Challenge.code())?;
        end(data)?;
        let mut out = Vec::new();
        for c in &self.state.credentials {
            entry(&mut out, Tag::Name, &[&c.name])?;
            match (c.kind, c.require_touch) {
                (Kind::Hotp, true) => return Err(Refusal::HotpTouch.into()),
                (Kind::Hotp, false) => entry(&mut out, Tag::NoResponse, &[&[c.digits]])?,
                (Kind::Totp, true) => entry(&mut out, Tag::TouchRequired, &[&[c.digits]])?,
                (Kind::Totp, false) => self.response(&mut out, c, challenge, truncated)?,
            }
        }
        Ok(out)
    }

    fn response(
        &self,
        out: &mut Vec<u8>,
        c: &Credential,
        challenge: &[u8],
        truncated: bool,
    ) -> Result<(), Stop> {
        if c.only_increasing {
            return Err(Refusal::OnlyIncreasing.into());
        }
        if truncated && c.algorithm != Algorithm::HmacSha1 {
            return Err(Refusal::Truncation.into());
        }
        let mac = (self.hmac)(c.algorithm, &c.key, challenge);
        if truncated {
            let mac = <[u8; 20]>::try_from(mac).map_err(|_| Refusal::Hmac)?;
            entry(
                out,
                Tag::TruncatedResponse,
                &[&[c.digits], &truncate_sha1(&mac)],
            )
        } else {
            if mac.is_empty() {
                return Err(Refusal::Hmac.into());
            }
            entry(out, Tag::Response, &[&[c.digits], &mac])
        }
    }
}
