//! The commands. Each is a header and data for the `OpenPGP` application.

use super::{
    AID, ATTEST_CLA, ATTEST_INS, ATTESTATION_CERTIFICATE, AttestationKeyData, AttestedKey, BUTTON,
    FINGERPRINT_LENGTH, MAX_CERTIFICATE_LENGTH, TouchPolicy, TouchTarget,
};
use crate::Command;
use crate::Error;

pub(crate) const SELECT: u8 = 0xa4;
pub(crate) const SELECT_DATA: u8 = 0xa5;
pub(crate) const GET_DATA: u8 = 0xca;
pub(crate) const PUT_DATA: u8 = 0xda;
/// The cardholder certificate, tag `7F21`.
const CERTIFICATE: [u8; 2] = [0x7f, 0x21];

fn command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Command {
    Command {
        cla,
        ins,
        p1,
        p2,
        data: data.to_vec(),
    }
}

/// Select the application (`openpgp-card§7.2.1`).
#[must_use]
pub fn select() -> Command {
    command(0, SELECT, 0x04, 0x00, &AID)
}

/// Make the card write an attestation statement for `key`, **overwriting** that key's cardholder
/// certificate. The key must have been generated on the device. The pages read name no `PIN` for
/// this; any verification is the caller's business. The answer has no data.
#[must_use]
pub fn attest(key: AttestedKey) -> Command {
    command(ATTEST_CLA, ATTEST_INS, key.p1(), 0x00, &[])
}

/// Point at the cardholder certificate of `key`, so that [`get_certificate`] reads it
/// (`openpgp-card§7.2.5`).
#[must_use]
pub fn select_certificate(key: AttestedKey) -> Command {
    let [high, low] = CERTIFICATE;
    let data = [0x60, 0x04, 0x5c, 0x02, high, low];
    command(0, SELECT_DATA, key.certificate_occurrence(), 0x04, &data)
}

/// Read the cardholder certificate pointed at: after [`attest`], the statement.
#[must_use]
pub fn get_certificate() -> Command {
    let [high, low] = CERTIFICATE;
    command(0, GET_DATA, high, low, &[])
}

/// Read the certificate of the attestation key.
#[must_use]
pub fn get_attestation_certificate() -> Command {
    command(0, GET_DATA, 0, ATTESTATION_CERTIFICATE, &[])
}

/// Replace the certificate of the attestation key. **The factory one can never be restored.**
/// Needs `PW3`. An empty certificate is refused, since it would delete the object.
///
/// # Errors
///
/// When `der` is empty or longer than [`MAX_CERTIFICATE_LENGTH`].
pub fn put_attestation_certificate(der: &[u8]) -> Result<Command, Error> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_LENGTH {
        return Err(Error::BadValue(ATTESTATION_CERTIFICATE));
    }
    Ok(command(0, PUT_DATA, 0, ATTESTATION_CERTIFICATE, der))
}

/// Read one of the objects describing the attestation key.
#[must_use]
pub fn get_attestation_key_data(item: AttestationKeyData) -> Command {
    command(0, GET_DATA, 0, item.code(), &[])
}

/// Write one of the objects describing the attestation key. Needs `PW3`. **Writing
/// [`AttestationKeyData::Algorithm`] can destroy the key:** a key that no longer matches its
/// attributes is wiped (`openpgp-enhancements`), and **the factory one can never be restored.**
/// The attributes are sent as given (`openpgp-card§4.4.3.9`); `curve25519` is not allowed for
/// this key and is not checked here. An empty value is refused, since it would delete the object.
///
/// # Errors
///
/// When `value` is empty, or is not [`FINGERPRINT_LENGTH`] bytes for a fingerprint or four for the
/// date.
pub fn put_attestation_key_data(item: AttestationKeyData, value: &[u8]) -> Result<Command, Error> {
    let fits = match item {
        AttestationKeyData::Algorithm => !value.is_empty(),
        AttestationKeyData::Fingerprint | AttestationKeyData::CaFingerprint => {
            value.len() == FINGERPRINT_LENGTH
        }
        AttestationKeyData::GenerationDate => value.len() == 4,
    };
    if !fits {
        return Err(Error::BadValue(item.code()));
    }
    Ok(command(0, PUT_DATA, 0, item.code(), value))
}

/// Read a user interaction flag; see [`super::parse_touch_policy`].
#[must_use]
pub fn get_touch_policy(target: TouchTarget) -> Command {
    command(0, GET_DATA, 0, target.code(), &[])
}

/// Set a user interaction flag. Needs `PW3`. [`TouchPolicy::Permanent`] and
/// [`TouchPolicy::PermanentCached`] **cannot be undone** short of a factory reset.
#[must_use]
pub fn set_touch_policy(target: TouchTarget, policy: TouchPolicy) -> Command {
    command(0, PUT_DATA, 0, target.code(), &[policy.code(), BUTTON])
}
