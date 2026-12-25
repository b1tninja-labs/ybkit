//! Yubico's `PIV` commands on the emulated device (`yubico:piv-extensions`, and
//! `yubico:piv-attestation§Implementation` for what a reset keeps).
//!
//! Standard `PIV` is not emulated, so the caller states what it would have established: see
//! [`PivAccess`] and [`Emulated::block_pin_and_puk`]. No key material is kept, only which slots
//! hold a key. The only status words listed are for a reset that is not allowed and a management key that has
//! not authenticated; otherwise there is success or a [`Refusal`].

use std::collections::BTreeSet;

use super::{Emulated, Refusal, Response, SUCCESS};
use crate::Command;
use crate::piv::{
    DELETE_KEY_P1, ImportTag, Instruction, KeyAlgorithm, MANAGEMENT_KEY_LENGTH, ManagementKeyTouch,
    MetadataTag, PIN_POLICY_TAG, PinPolicy, RESET_NOT_BLOCKED, SET_MANAGEMENT_KEY_ALGORITHM,
    SET_MANAGEMENT_KEY_NOT_AUTHENTICATED, SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_CACHED,
    SET_MANAGEMENT_KEY_P2_NO_TOUCH, SET_MANAGEMENT_KEY_P2_TOUCH, SLOT_ATTESTATION,
    SLOT_MANAGEMENT_KEY, SLOT_PIN, SLOT_PUK, TOUCH_POLICY_TAG, TouchPolicy, is_attestable_slot,
};

/// What standard `PIV` would have established in this session. Nothing is checked: the caller
/// says so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PivAccess {
    /// The management key has authenticated.
    pub management_key: bool,
    /// The `PIN` has been verified.
    pub pin: bool,
}

/// What the `PIV` application keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Piv {
    keys: BTreeSet<u8>,
    /// `None` until set: no page gives what a new device reports of its management key.
    management_key_touch: Option<ManagementKeyTouch>,
    /// `None` until set: no page gives the default counts.
    retries: Option<(u8, u8)>,
    blocked: bool,
}

impl Default for Piv {
    /// As delivered: only the pre-loaded attestation key.
    fn default() -> Self {
        Self {
            keys: BTreeSet::from([SLOT_ATTESTATION]),
            management_key_touch: None,
            retries: None,
            blocked: false,
        }
    }
}

/// Refuse a reference the page gives to something other than a key.
const fn key_slot(slot: u8) -> Result<u8, Refusal> {
    match slot {
        SLOT_PIN | SLOT_PUK | SLOT_MANAGEMENT_KEY | DELETE_KEY_P1 => Err(Refusal::Slot),
        _ => Ok(slot),
    }
}

/// One entry, with the length forms `crate::piv` infers for its commands.
fn entry<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8]), Refusal> {
    let (tag, length, rest) = match *data {
        [tag, short @ 0..=0x7f, rest @ ..] => (*tag, usize::from(*short), rest),
        [tag, 0x81, low, rest @ ..] => (*tag, usize::from(*low), rest),
        [tag, 0x82, high, low, rest @ ..] => {
            (*tag, usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return Err(Refusal::Key),
    };
    let (value, rest) = rest.split_at_checked(length).ok_or(Refusal::Key)?;
    *data = rest;
    Ok((tag, value))
}

/// Check the data of an import: all five `RSA` values or the `EC` scalar, and the policies.
fn check_import(mut data: &[u8], firmware: [u8; 3]) -> Result<(), Refusal> {
    const RSA: [u8; 5] = [
        ImportTag::P.code(),
        ImportTag::Q.code(),
        ImportTag::Dp.code(),
        ImportTag::Dq.code(),
        ImportTag::Qinv.code(),
    ];
    let has_policies = matches!(firmware[0], 4 | 5);
    let mut seen = BTreeSet::new();
    while !data.is_empty() {
        let (tag, value) = entry(&mut data)?;
        if value.is_empty() || !seen.insert(tag) {
            return Err(Refusal::Key);
        }
        if tag == PIN_POLICY_TAG || tag == TOUCH_POLICY_TAG {
            let &[code] = value else {
                return Err(Refusal::Key);
            };
            if !has_policies {
                return Err(Refusal::Firmware);
            }
            if tag == PIN_POLICY_TAG {
                PinPolicy::from_code(code).ok_or(Refusal::Key)?;
            } else if TouchPolicy::from_code(code).ok_or(Refusal::Key)? == TouchPolicy::Cached
                && firmware < [4, 3, 0]
            {
                return Err(Refusal::Firmware);
            }
        } else if ImportTag::from_code(tag).is_none() {
            return Err(Refusal::Key);
        }
    }
    seen.remove(&PIN_POLICY_TAG);
    seen.remove(&TOUCH_POLICY_TAG);
    if seen.iter().eq(&RSA) || seen.iter().eq(&[ImportTag::S.code()]) {
        Ok(())
    } else {
        Err(Refusal::Key)
    }
}

impl<H> Emulated<H> {
    /// State what standard `PIV` authentication has established.
    pub const fn set_piv_access(&mut self, access: PivAccess) {
        self.piv_access = access;
    }

    /// Stand in for the failed standard `PIV` tries that block both `PIN` and `PUK`.
    pub const fn block_pin_and_puk(&mut self) {
        self.state.piv.blocked = true;
        self.piv_access.pin = false;
    }

    /// Answer one of Yubico's commands to the `PIV` application. Selecting it is standard `PIV`,
    /// so calling this is addressing it. Success is `0x9000`, which `piv-extensions` does not
    /// state.
    ///
    /// # Errors
    ///
    /// Where nothing read says what a device does; see [`Refusal`]. Nothing changes then.
    pub fn piv(&mut self, command: &Command) -> Result<Response, Refusal> {
        if command.cla != 0 {
            return Err(Refusal::Form);
        }
        let instruction =
            Instruction::from_code(command.ins).ok_or(Refusal::Instruction(command.ins))?;
        let answer = match instruction {
            Instruction::SetManagementKey => return self.set_management_key(command),
            Instruction::ImportAsymmetricKey => self.import_key(command),
            Instruction::GetVersion => self.version(command),
            Instruction::Reset => return self.reset(command),
            Instruction::SetPinRetries => self.set_pin_retries(command),
            Instruction::Attest => self.attest(command),
            Instruction::GetSerial => self.serial(command),
            Instruction::GetMetadata => self.metadata(command),
            Instruction::MoveOrDeleteKey => self.move_or_delete(command),
        };
        answer.map(|data| Response::new(data, SUCCESS))
    }

    const fn management_authenticated(&self) -> Result<(), Refusal> {
        if self.piv_access.management_key {
            Ok(())
        } else {
            Err(Refusal::Authentication)
        }
    }

    fn set_management_key(&mut self, command: &Command) -> Result<Response, Refusal> {
        let touch = match (command.p1, command.p2) {
            (SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_NO_TOUCH) => ManagementKeyTouch::Never,
            (SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_TOUCH) => ManagementKeyTouch::Always,
            (SET_MANAGEMENT_KEY_P1, SET_MANAGEMENT_KEY_P2_CACHED) => {
                // Cached touch of a key starts at 4.3; taken to hold here too.
                if self.state.settings.firmware < [4, 3, 0] {
                    return Err(Refusal::Firmware);
                }
                ManagementKeyTouch::Cached
            }
            _ => return Err(Refusal::Form),
        };
        let head = [SET_MANAGEMENT_KEY_ALGORITHM, SLOT_MANAGEMENT_KEY, 24];
        if command.data.len() != head.len() + MANAGEMENT_KEY_LENGTH
            || !command.data.starts_with(&head)
        {
            return Err(Refusal::Form);
        }
        if !self.piv_access.management_key {
            return Ok(Response::status(SET_MANAGEMENT_KEY_NOT_AUTHENTICATED));
        }
        if touch != ManagementKeyTouch::Never && !matches!(self.state.settings.firmware[0], 4 | 5) {
            return Err(Refusal::Firmware);
        }
        self.state.piv.management_key_touch = Some(touch);
        Ok(Response::new(Vec::new(), SUCCESS))
    }

    fn import_key(&mut self, command: &Command) -> Result<Vec<u8>, Refusal> {
        self.management_authenticated()?;
        let slot = key_slot(command.p2)?;
        check_import(&command.data, self.state.settings.firmware)?;
        self.state.piv.keys.insert(slot);
        Ok(Vec::new())
    }

    fn reset(&mut self, command: &Command) -> Result<Response, Refusal> {
        if (command.p1, command.p2) != (0, 0) || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        if !self.state.piv.blocked {
            return Ok(Response::status(RESET_NOT_BLOCKED));
        }
        let attestation = self.state.piv.keys.contains(&SLOT_ATTESTATION);
        self.state.piv = Piv::default();
        if !attestation {
            self.state.piv.keys.remove(&SLOT_ATTESTATION);
        }
        self.piv_access = PivAccess::default();
        Ok(Response::new(Vec::new(), SUCCESS))
    }

    fn set_pin_retries(&mut self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if command.p1 == 0 || command.p2 == 0 || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        self.management_authenticated()?;
        if !self.piv_access.pin || self.state.piv.blocked {
            return Err(Refusal::Authentication);
        }
        self.state.piv.retries = Some((command.p1, command.p2));
        // The verified `PIN` has been replaced by the default.
        self.piv_access.pin = false;
        Ok(Vec::new())
    }

    /// Taken to be the device's firmware version.
    fn version(&self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if (command.p1, command.p2) != (0, 0) || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        Ok(self.state.settings.firmware.to_vec())
    }

    /// Never answers: no certificate is made.
    fn attest(&self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if command.p2 != 0 || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        let firmware = self.state.settings.firmware;
        if !matches!(firmware[0], 4 | 5) || firmware < [4, 3, 0] {
            return Err(Refusal::Firmware);
        }
        if !is_attestable_slot(command.p1) {
            return Err(Refusal::Slot);
        }
        Err(Refusal::Certificate)
    }

    /// Answers for the `PIN` and `PUK` once their retry counts are set, and for the management key
    /// once it is set: until then the values are not known.
    fn metadata(&self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if command.p1 != 0 || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        let [major, minor, _] = self.state.settings.firmware;
        if major != 5 || minor < 3 {
            return Err(Refusal::Firmware);
        }
        let piv = &self.state.piv;
        let algorithm = MetadataTag::Algorithm.code();
        let default = MetadataTag::DefaultValue.code();
        match command.p2 {
            slot @ (SLOT_PIN | SLOT_PUK) => {
                let (pin, puk) = piv.retries.ok_or(Refusal::Metadata)?;
                let total = if slot == SLOT_PIN { pin } else { puk };
                let remaining = if piv.blocked { 0 } else { total };
                let none = KeyAlgorithm::PinOrPuk.code();
                let retries = MetadataTag::Retries.code();
                Ok(vec![
                    algorithm, 1, none, default, 1, 1, retries, 2, total, remaining,
                ])
            }
            SLOT_MANAGEMENT_KEY => {
                let touch = match piv.management_key_touch.ok_or(Refusal::Metadata)? {
                    ManagementKeyTouch::Never => TouchPolicy::Never,
                    ManagementKeyTouch::Always => TouchPolicy::Always,
                    ManagementKeyTouch::Cached => TouchPolicy::Cached,
                };
                let key = KeyAlgorithm::TripleDes.code();
                let policy = MetadataTag::Policy.code();
                let pin = PinPolicy::Default.code();
                Ok(vec![
                    algorithm,
                    1,
                    key,
                    policy,
                    2,
                    pin,
                    touch.code(),
                    default,
                    1,
                    0,
                ])
            }
            SLOT_ATTESTATION => Err(Refusal::Metadata),
            slot if is_attestable_slot(slot) => Err(Refusal::Metadata),
            _ => Err(Refusal::Slot),
        }
    }

    fn serial(&self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if (command.p1, command.p2) != (0, 0) || !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        if self.state.settings.firmware[0] != 5 {
            return Err(Refusal::Firmware);
        }
        let serial = self.state.settings.serial.ok_or(Refusal::Serial)?;
        Ok(serial.to_be_bytes().to_vec())
    }

    /// The page does not say these need authentication. Requiring it is the cautious choice.
    fn move_or_delete(&mut self, command: &Command) -> Result<Vec<u8>, Refusal> {
        if !command.data.is_empty() {
            return Err(Refusal::Form);
        }
        self.management_authenticated()?;
        let [major, minor, _] = self.state.settings.firmware;
        if major != 5 || minor < 7 {
            return Err(Refusal::Firmware);
        }
        let from = key_slot(command.p2)?;
        let to = if command.p1 == DELETE_KEY_P1 {
            None
        } else {
            let to = key_slot(command.p1)?;
            if from == SLOT_ATTESTATION || to == SLOT_ATTESTATION || from == to {
                return Err(Refusal::Slot);
            }
            Some(to)
        };
        if !self.state.piv.keys.contains(&from) {
            return Err(Refusal::EmptySlot);
        }
        if let Some(to) = to
            && !self.state.piv.keys.insert(to)
        {
            return Err(Refusal::Occupied);
        }
        self.state.piv.keys.remove(&from);
        Ok(Vec::new())
    }
}
