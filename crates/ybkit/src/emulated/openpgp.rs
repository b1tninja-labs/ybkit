//! Yubico's `OpenPGP` additions on the emulated device (`yubico:pgp-attestation`,
//! `yubico:openpgp-enhancements`), carried by the standard commands of `gnupg:openpgp-card`.
//!
//! Only the commands of [`crate::openpgp`] are answered. `VERIFY` is not emulated, so the caller
//! states what it would have established: see [`OpenPgpAccess`]. No key is kept and **no
//! certificate is made**: attestation is refused, and so is reading the factory attestation
//! certificate, which this device does not have. The data objects of the attestation key are kept
//! as written; its factory values are not given, so reading one never written is refused. No reset
//! is emulated, so a permanent touch policy and a replaced attestation certificate stay.

use std::fmt;

use super::{Emulated, Refusal, Response, SUCCESS};
use crate::Command;
use crate::openpgp::{
    self, ATTEST_CLA, ATTEST_INS, ATTESTATION_CERTIFICATE, AttestationKeyData, AttestedKey,
    GET_DATA, MAX_CERTIFICATE_LENGTH, PUT_DATA, SECURITY_STATUS_NOT_SATISFIED, SELECT, SELECT_DATA,
    TouchPolicy, TouchTarget,
};

/// The first firmware with a certificate slot for each key and for the attestation template
/// (`openpgp-enhancements`). `pgp-attestation` dates attestation to 5.2; the later one is taken.
const SLOTS_FIRMWARE: [u8; 3] = [5, 2, 3];
/// Attestation, and with it its certificate, its flag and the statement's slot.
const ATTESTATION_FIRMWARE: [u8; 3] = [5, 2, 0];
const CACHING_FIRMWARE: [u8; 3] = [5, 2, 3];

/// What `VERIFY` would have established in this session. Nothing is checked: the caller says so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenPgpAccess {
    /// `PW3`, the administration password, has been verified.
    pub pw3: bool,
}

/// Which cardholder certificate the card points at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Pointer {
    /// Just selected: the first occurrence.
    #[default]
    Undefined,
    At(u8),
    /// Another object was read or written after a later occurrence was selected. Nothing read says
    /// whether the selection survives that.
    Unsettled,
}

/// What the `OpenPGP` application keeps.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct OpenPgp {
    /// By occurrence: `AUT`, `DEC`, `SIG`.
    certificates: [Vec<u8>; 3],
    /// `None` while it is the factory one.
    attestation_certificate: Option<Vec<u8>>,
    /// In the order of the data objects `DA` to `DD`; `None` while never written.
    key_data: [Option<Vec<u8>>; 4],
    /// In the order of the data objects `D6` to `D9`.
    touch: [TouchPolicy; 4],
}

impl Default for OpenPgp {
    fn default() -> Self {
        Self {
            certificates: Default::default(),
            attestation_certificate: None,
            key_data: Default::default(),
            touch: [TouchPolicy::Disabled; 4],
        }
    }
}

impl fmt::Debug for OpenPgp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenPgp")
            .field(
                "certificate_lengths",
                &self.certificates.each_ref().map(Vec::len),
            )
            .field(
                "replaced_attestation_certificate_length",
                &self.attestation_certificate.as_ref().map(Vec::len),
            )
            .field(
                "attestation_key_data_lengths",
                &self.key_data.each_ref().map(|v| v.as_ref().map(Vec::len)),
            )
            .field("touch", &self.touch)
            .finish()
    }
}

const fn touch_index(target: TouchTarget) -> usize {
    match target {
        TouchTarget::Signature => 0,
        TouchTarget::Decryption => 1,
        TouchTarget::Authentication => 2,
        TouchTarget::Attestation => 3,
    }
}

const fn key_data_index(item: AttestationKeyData) -> usize {
    match item {
        AttestationKeyData::Algorithm => 0,
        AttestationKeyData::Fingerprint => 1,
        AttestationKeyData::CaFingerprint => 2,
        AttestationKeyData::GenerationDate => 3,
    }
}

const fn answer(data: Vec<u8>) -> Response {
    Response::new(data, SUCCESS)
}

impl<H> Emulated<H> {
    /// State what `VERIFY` has established.
    pub const fn set_openpgp_access(&mut self, access: OpenPgpAccess) {
        self.openpgp_access = access;
    }

    /// Stand in for the standard write of a key's cardholder certificate. The bytes are kept as
    /// given; nothing makes or checks a certificate.
    pub fn store_cardholder_certificate(&mut self, key: AttestedKey, bytes: &[u8]) {
        let index = usize::from(key.certificate_occurrence());
        self.state.openpgp.certificates[index] = bytes.to_vec();
    }

    /// Answer a command to the `OpenPGP` application. Only `SELECT` is answered until it has
    /// selected the application.
    ///
    /// # Errors
    ///
    /// Where nothing read says what a device does; see [`Refusal`]. Nothing changes then.
    pub fn openpgp(&mut self, command: &Command) -> Result<Response, Refusal> {
        if *command == openpgp::select() {
            self.openpgp_pointer = Some(Pointer::Undefined);
            return Ok(answer(Vec::new()));
        }
        // The builders give every header and data; anything else is not in the documents.
        match (command.cla, command.ins) {
            (ATTEST_CLA, ATTEST_INS) => self.openpgp_attest(command),
            (0, SELECT_DATA) => self.select_data(command),
            (0, GET_DATA) => self.get_data(command),
            (0, PUT_DATA) => self.put_data(command),
            (0, ins) if ins != SELECT => Err(Refusal::Instruction(ins)),
            _ => Err(Refusal::Form),
        }
    }

    fn pointer(&self) -> Result<Pointer, Refusal> {
        self.openpgp_pointer.ok_or(Refusal::NotSelected)
    }

    fn since(&self, firmware: [u8; 3]) -> Result<(), Refusal> {
        if self.state.settings.firmware < firmware {
            Err(Refusal::Firmware)
        } else {
            Ok(())
        }
    }

    fn openpgp_attest(&self, command: &Command) -> Result<Response, Refusal> {
        self.pointer()?;
        let keys = [
            AttestedKey::Signature,
            AttestedKey::Decryption,
            AttestedKey::Authentication,
        ];
        if !keys.iter().any(|&key| *command == openpgp::attest(key)) {
            return Err(Refusal::Form);
        }
        self.since(ATTESTATION_FIRMWARE)?;
        Err(Refusal::Certificate)
    }

    fn select_data(&mut self, command: &Command) -> Result<Response, Refusal> {
        self.pointer()?;
        let key = [
            AttestedKey::Authentication,
            AttestedKey::Decryption,
            AttestedKey::Signature,
        ]
        .into_iter()
        .find(|&key| *command == openpgp::select_certificate(key))
        .ok_or(Refusal::Form)?;
        self.since(SLOTS_FIRMWARE)?;
        self.openpgp_pointer = Some(Pointer::At(key.certificate_occurrence()));
        Ok(answer(Vec::new()))
    }

    /// Note that an object other than the cardholder certificate was read or written.
    fn leave_certificate(&mut self) {
        if let Some(Pointer::At(1..)) = self.openpgp_pointer {
            self.openpgp_pointer = Some(Pointer::Unsettled);
        }
    }

    fn get_data(&mut self, command: &Command) -> Result<Response, Refusal> {
        let pointer = self.pointer()?;
        if *command == openpgp::get_certificate() {
            let occurrence = match pointer {
                Pointer::Undefined => 0,
                Pointer::At(occurrence) => occurrence,
                Pointer::Unsettled => return Err(Refusal::Pointer),
            };
            self.openpgp_pointer = Some(Pointer::At(occurrence));
            let certificate = &self.state.openpgp.certificates[usize::from(occurrence)];
            return Ok(answer(certificate.clone()));
        }
        let data = if *command == openpgp::get_attestation_certificate() {
            self.since(SLOTS_FIRMWARE)?;
            let replaced = self.state.openpgp.attestation_certificate.as_ref();
            replaced.ok_or(Refusal::Certificate)?.clone()
        } else if let Some(item) = AttestationKeyData::from_code(command.p2) {
            if *command != openpgp::get_attestation_key_data(item) {
                return Err(Refusal::Form);
            }
            self.since(ATTESTATION_FIRMWARE)?;
            let written = self.state.openpgp.key_data[key_data_index(item)].as_ref();
            written.ok_or(Refusal::KeyData)?.clone()
        } else {
            let target = TouchTarget::from_code(command.p2).ok_or(Refusal::Form)?;
            if *command != openpgp::get_touch_policy(target) {
                return Err(Refusal::Form);
            }
            if target == TouchTarget::Attestation {
                self.since(ATTESTATION_FIRMWARE)?;
            }
            let policy = self.state.openpgp.touch[touch_index(target)];
            // The second byte, a button, is what the builder writes.
            openpgp::set_touch_policy(target, policy).data
        };
        self.leave_certificate();
        Ok(answer(data))
    }

    fn put_data(&mut self, command: &Command) -> Result<Response, Refusal> {
        self.pointer()?;
        if command.p1 != 0 {
            return Err(Refusal::Form);
        }
        if command.p2 == ATTESTATION_CERTIFICATE {
            // Writing nothing would delete the object; what is left then is not given.
            if command.data.is_empty() || command.data.len() > MAX_CERTIFICATE_LENGTH {
                return Err(Refusal::Form);
            }
            // Firmware first: a device without the object does not get as far as the password.
            self.since(SLOTS_FIRMWARE)?;
            if !self.openpgp_access.pw3 {
                return Ok(Response::status(SECURITY_STATUS_NOT_SATISFIED));
            }
            self.state.openpgp.attestation_certificate = Some(command.data.clone());
        } else if let Some(item) = AttestationKeyData::from_code(command.p2) {
            let built = openpgp::put_attestation_key_data(item, &command.data);
            if built.ok().as_ref() != Some(command) {
                return Err(Refusal::Form);
            }
            self.since(ATTESTATION_FIRMWARE)?;
            if !self.openpgp_access.pw3 {
                return Ok(Response::status(SECURITY_STATUS_NOT_SATISFIED));
            }
            self.state.openpgp.key_data[key_data_index(item)] = Some(command.data.clone());
        } else {
            let target = TouchTarget::from_code(command.p2).ok_or(Refusal::Form)?;
            let policy = command.data.first().copied();
            let policy = policy
                .and_then(TouchPolicy::from_code)
                .ok_or(Refusal::Form)?;
            if *command != openpgp::set_touch_policy(target, policy) {
                return Err(Refusal::Form);
            }
            if target == TouchTarget::Attestation {
                self.since(ATTESTATION_FIRMWARE)?;
            }
            if !self.openpgp_access.pw3 {
                return Ok(Response::status(SECURITY_STATUS_NOT_SATISFIED));
            }
            if matches!(policy, TouchPolicy::Cached | TouchPolicy::PermanentCached) {
                self.since(CACHING_FIRMWARE)?;
            }
            let kept = &mut self.state.openpgp.touch[touch_index(target)];
            if matches!(kept, TouchPolicy::Permanent | TouchPolicy::PermanentCached) {
                return Err(Refusal::Permanent);
            }
            *kept = policy;
        }
        self.leave_certificate();
        Ok(answer(Vec::new()))
    }
}
