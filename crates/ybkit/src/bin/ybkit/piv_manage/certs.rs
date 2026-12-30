//! The certificate of each slot: a data object read with `GET DATA` and replaced with `PUT DATA`
//! (`nist:sp800-73pt2-5§3.1.2`, `§3.3.1`), under the tags and in the layout of
//! `yubico:piv-commands` ("Get Data", "Encoded certificate"). Making one signs with the slot's key
//! through `GENERAL AUTHENTICATE` (`sp800-73pt2-5§3.2.4`, `§A.3`, `§A.4.1`).

use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::{Encoding, U64, U4096};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384};
use ybkit::Command;
use ybkit::piv::{KeyAlgorithm, SLOT_ATTESTATION};

use super::card::{
    METADATA_SINCE, Pin, ask_management_key, ask_pin, fetch, open, parts, refused, send, unlock,
    verify_pin,
};
use super::keys::key_metadata;
use super::x509::{self, Subject, tlv};
use crate::admin::{Host, apdu, confirm};
use crate::openpgp::manage::pem;
use crate::pcsc::Transmit;

/// `INS` of `GET DATA` and `PUT DATA`, and their `P1` and `P2`.
const GET_DATA_INS: u8 = 0xcb;
const PUT_DATA_INS: u8 = 0xdb;
const DATA_P1_P2: [u8; 2] = [0x3f, 0xff];
/// The tag list, the data, and in a certificate object the certificate, its compression byte and
/// the unused check.
const TAG_LIST: u32 = 0x5c;
const DATA: u32 = 0x53;
const CERTIFICATE: u32 = 0x70;
const CERT_INFO: u32 = 0x71;
const LRC: u32 = 0xfe;
/// The `GENERAL AUTHENTICATE` instruction and its template.
const AUTHENTICATE_INS: u8 = 0x87;
const TEMPLATE: u8 = 0x7c;
const CHALLENGE: u32 = 0x81;
const RESPONSE: u8 = 0x82;
/// Yubico's object of the attestation certificate.
pub const ATTESTATION_OBJECT: u32 = 0x005f_ff01;
/// The longest certificate taken, so that every length stays within two bytes.
const LONGEST: usize = 60_000;

/// The object holding the certificate of a slot (`yubico:piv-commands`, Tables 4B and 5A).
pub fn object_of(slot: u8) -> u32 {
    match slot {
        0x9a => 0x005f_c105,
        0x9c => 0x005f_c10a,
        0x9d => 0x005f_c10b,
        0x9e => 0x005f_c101,
        SLOT_ATTESTATION => ATTESTATION_OBJECT,
        // The retired slots `82` to `95`, `5FC10D` to `5FC120`.
        retired => 0x005f_c10d + u32::from(retired.saturating_sub(0x82)),
    }
}

/// The tag list naming one object.
fn tag_list(object: u32) -> Vec<u8> {
    let bytes: Vec<u8> = object
        .to_be_bytes()
        .into_iter()
        .skip_while(|&byte| byte == 0)
        .collect();
    tlv(TAG_LIST, &[&bytes])
}

fn data_command(ins: u8, data: Vec<u8>) -> Command {
    let [p1, p2] = DATA_P1_P2;
    Command {
        cla: 0x00,
        ins,
        p1,
        p2,
        data,
    }
}

/// `GET DATA` of one object, as bytes.
pub fn get_data(object: u32) -> Result<Vec<u8>, String> {
    apdu(&data_command(GET_DATA_INS, tag_list(object)), true)
}

/// `PUT DATA`, which replaces the whole content of one object.
pub fn put_data(object: u32, content: &[u8]) -> Command {
    let mut data = tag_list(object);
    data.extend(tlv(DATA, &[content]));
    data_command(PUT_DATA_INS, data)
}

/// The content of a certificate object. The attestation object holds the certificate alone.
fn certificate_content(object: u32, der: &[u8]) -> Vec<u8> {
    let mut content = tlv(CERTIFICATE, &[der]);
    if object != ATTESTATION_OBJECT {
        content.extend(tlv(CERT_INFO, &[&[0]]));
        content.extend(tlv(LRC, &[]));
    }
    content
}

/// The certificate inside what `GET DATA` answered.
fn read_certificate(answer: &[u8]) -> Result<&[u8], String> {
    let bad = || "the object is not a certificate object".to_owned();
    let mut content = x509::only(answer, 0x53).ok_or_else(bad)?;
    let certificate = x509::take(&mut content, 0x70).ok_or_else(bad)?;
    let mut rest = content;
    while !rest.is_empty() {
        let (tag, value) = x509::next(&mut rest).ok_or_else(bad)?;
        // `nist:sp800-73pt1-5§A`: zero is uncompressed, one is `GZIP`.
        if tag == CERT_INFO && value != [0] {
            return Err(
                "the certificate is stored compressed, which ybkit does not read".to_owned(),
            );
        }
    }
    if pem::is_sequence(certificate) {
        Ok(certificate)
    } else {
        Err(bad())
    }
}

pub fn export(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let request = get_data(object_of(slot))?;
    host.with_card(reader, &mut |card| {
        open(card)?;
        match fetch(card, &request, "GET DATA")? {
            (data, 0x9000) => read_certificate(&data).map(pem::encode),
            (_, 0x6a82) => Err(format!("slot {slot:02x} holds no certificate")),
            (_, status) => Err(format!("GET DATA: the card answered {status:04X}")),
        }
    })
}

pub fn import(slot: u8, file: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let der = pem::certificate(&host.read_file(file)?)
        .map_err(|error| format!("{error}; nothing was sent"))?;
    if der.len() > LONGEST {
        return Err("the certificate is too long; nothing was sent".to_owned());
    }
    let (word, loss) = if slot == SLOT_ATTESTATION {
        (
            "REPLACE-ATTESTATION-CERTIFICATE",
            format!(
                "This replaces the attestation certificate on: {reader}\nThe one from the \
                 factory can NEVER be restored, not even by a reset"
            ),
        )
    } else {
        (
            "OVERWRITE-CERTIFICATE",
            format!("This replaces the certificate of slot {slot:02x} on: {reader}"),
        )
    };
    confirm(host, word, &loss)?;
    let key = ask_management_key(host)?;
    let object = object_of(slot);
    let request = parts(&put_data(object, &certificate_content(object, &der)), false)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        unlock(card, version, &key)?;
        store(card, &request)?;
        Ok(format!("the certificate of slot {slot:02x} is stored"))
    })
}

fn store(card: &mut dyn Transmit, request: &[zeroize::Zeroizing<Vec<u8>>]) -> Result<(), String> {
    match send(card, request, "store certificate")?.1 {
        0x9000 => Ok(()),
        status => Err(refused("store certificate", status)),
    }
}

/// `PUT DATA` of the object with no content. No page shows a deletion; `§3.3.1` says `PUT DATA`
/// replaces the content completely.
pub fn delete(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let (word, loss) = if slot == SLOT_ATTESTATION {
        (
            "DELETE-ATTESTATION-CERTIFICATE",
            format!(
                "This deletes the attestation certificate on: {reader}\nThe one from the factory \
                 can NEVER be restored, not even by a reset"
            ),
        )
    } else {
        (
            "DELETE-CERTIFICATE",
            format!("This deletes the certificate of slot {slot:02x} on: {reader}"),
        )
    };
    confirm(host, word, &loss)?;
    let key = ask_management_key(host)?;
    let request = parts(&put_data(object_of(slot), &[]), false)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        unlock(card, version, &key)?;
        match send(card, &request, "delete certificate")?.1 {
            0x9000 => Ok(format!("the certificate of slot {slot:02x} is deleted")),
            status => Err(refused("delete certificate", status)),
        }
    })
}

/// The bytes of the one `PEM` block with this label (`RFC 7468` §2).
pub fn pem_block(file: &[u8], label: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(file).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = text.split(['\r', '\n']);
    lines.by_ref().find(|line| line.trim_end() == begin)?;
    let mut body = zeroize::Zeroizing::new(String::with_capacity(text.len()));
    for line in lines {
        if line.trim_end() == end {
            return pem::decode(body.as_bytes()).map(zeroize::Zeroizing::new);
        }
        body.extend(line.chars().filter(|c| !c.is_ascii_whitespace()));
    }
    None
}

/// A public key file: `PEM` or `DER` `SubjectPublicKeyInfo`.
fn read_public_key(file: &[u8]) -> Option<Subject> {
    match pem_block(file, "PUBLIC KEY") {
        Some(der) => x509::read_public_key_info(&der),
        None => x509::read_public_key_info(file),
    }
}

/// The public key of the slot: the card's from 5.3, which a file given must agree with; before
/// that the file's, which only the signature can check ([`verifies`]).
fn public_key(
    card: &mut dyn Transmit,
    version: [u8; 3],
    slot: u8,
    given: Option<&Subject>,
) -> Result<Subject, String> {
    if version < METADATA_SINCE {
        let given = given.ok_or(
            "before firmware 5.3 the card does not tell its public key; give a public key file. \
             No PIN was sent",
        )?;
        return Ok(Subject {
            algorithm: given.algorithm,
            info: given.info.clone(),
            modulus_length: given.modulus_length,
        });
    }
    let found = key_metadata(card, slot)?;
    let (Some(algorithm), Some(sent)) = (found.algorithm, found.public_key) else {
        return Err("the card reports no public key for that slot; no PIN was sent".to_owned());
    };
    let key = ybkit::piv::response::parse_public_key(&sent)
        .map_err(|error| format!("the public key: {error}"))?;
    let subject = x509::public_key_info(algorithm, &key)
        .and_then(|info| x509::read_public_key_info(&info))
        .ok_or("the card's public key is not one that can sign here; no PIN was sent")?;
    if given.is_some_and(|given| given.info != subject.info) {
        return Err("the public key file is not the key in that slot; no PIN was sent".to_owned());
    }
    Ok(subject)
}

/// What is sent to be signed: the digest, or for `RSA` the block of `EMSA-PKCS1-v1_5`
/// (`RFC 8017` §9.2).
pub fn to_be_signed(subject: &Subject, body: &[u8]) -> Vec<u8> {
    /// `DigestInfo` up to a `SHA-256` digest (§9.2, note 1).
    const SHA256_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    match subject.algorithm {
        KeyAlgorithm::EccP256 => Sha256::digest(body).to_vec(),
        KeyAlgorithm::EccP384 => Sha384::digest(body).to_vec(),
        _ => {
            let digest = Sha256::digest(body);
            let tail = SHA256_INFO.len() + digest.len();
            let mut block = vec![0xff; subject.modulus_length];
            block[0] = 0x00;
            block[1] = 0x01;
            let at = subject.modulus_length - tail;
            block[at - 1] = 0x00;
            block[at..at + SHA256_INFO.len()].copy_from_slice(&SHA256_INFO);
            block[at + SHA256_INFO.len()..].copy_from_slice(&digest);
            block
        }
    }
}

/// The bytes of a number of up to 4096 bits.
fn number(magnitude: &[u8]) -> Option<U4096> {
    let start = magnitude.iter().take_while(|&&byte| byte == 0).count();
    let magnitude = &magnitude[start..];
    let mut bytes = [0; U4096::BYTES];
    let at = bytes.len().checked_sub(magnitude.len())?;
    bytes[at..].copy_from_slice(magnitude);
    Some(U4096::from_be_slice(&bytes))
}

/// `RSAVP1` (`RFC 8017` §5.2.2): whether `signature` to the public exponent is `block`.
pub fn rsa_verifies(key: &[u8], signature: &[u8], block: &[u8]) -> Option<bool> {
    let mut values = x509::only(key, x509::SEQUENCE)?;
    let modulus = number(x509::take(&mut values, x509::INTEGER)?)?;
    let exponent = number(x509::take(&mut values, x509::INTEGER)?)?;
    let (signature, block) = (number(signature)?, number(block)?);
    let bits = exponent.bits_vartime();
    // Montgomery arithmetic needs an odd modulus, and the signature must be below it.
    if modulus.to_be_bytes()[U4096::BYTES - 1] & 1 == 0 || signature >= modulus || bits > 64 {
        return Some(false);
    }
    let mut low = [0; U64::BYTES];
    low.copy_from_slice(&exponent.to_be_bytes()[U4096::BYTES - U64::BYTES..]);
    let params = DynResidueParams::new(&modulus);
    let result =
        DynResidue::new(&signature, params).pow_bounded_exp(&U64::from_be_slice(&low), bits);
    Some(result.retrieve() == block)
}

/// Whether `signature` is one the key of `subject` made over `body`.
pub fn verifies(subject: &Subject, body: &[u8], signature: &[u8]) -> bool {
    let Some(key) = x509::key_bits(&subject.info) else {
        return false;
    };
    let digest = to_be_signed(subject, body);
    match subject.algorithm {
        KeyAlgorithm::EccP256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
            .and_then(|key| {
                key.verify_prehash(&digest, &p256::ecdsa::Signature::from_der(signature)?)
            })
            .is_ok(),
        KeyAlgorithm::EccP384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
            .and_then(|key| {
                key.verify_prehash(&digest, &p384::ecdsa::Signature::from_der(signature)?)
            })
            .is_ok(),
        _ => {
            signature.len() == subject.modulus_length
                && rsa_verifies(key, signature, &digest) == Some(true)
        }
    }
}

/// `GENERAL AUTHENTICATE` with the slot's key over `body`.
fn signature(
    card: &mut dyn Transmit,
    slot: u8,
    subject: &Subject,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let mut template = tlv(u32::from(RESPONSE), &[]);
    template.extend(tlv(CHALLENGE, &[&to_be_signed(subject, body)]));
    let request = Command {
        cla: 0x00,
        ins: AUTHENTICATE_INS,
        p1: subject.algorithm.code(),
        p2: slot,
        data: tlv(u32::from(TEMPLATE), &[&template]),
    };
    let (data, status) = send(card, &parts(&request, true)?, "sign")?;
    if status != 0x9000 {
        return Err(refused("sign", status));
    }
    let bad = || "sign: the answer is not a signature".to_owned();
    let mut inner = x509::only(&data, TEMPLATE).ok_or_else(bad)?;
    let signature = x509::take(&mut inner, RESPONSE).ok_or_else(bad)?;
    let fits = match subject.algorithm {
        KeyAlgorithm::EccP256 | KeyAlgorithm::EccP384 => pem::is_sequence(signature),
        _ => signature.len() == subject.modulus_length,
    };
    if !fits {
        return Err(bad());
    }
    // Before 5.3 the public key is only the one of the file given, so this is what shows that it
    // is the slot's, before anything is stored under it.
    if !verifies(subject, body, signature) {
        return Err(
            "sign: the signature does not verify against the public key, so that is not the key \
             in the slot; nothing was written"
                .to_owned(),
        );
    }
    Ok(signature.to_vec())
}

/// A self-signed certificate for `days`, stored in the slot's object, or with no days a
/// certification request. The card's signature is verified against the public key first.
pub fn sign(
    slot: u8,
    public_key_file: Option<&str>,
    subject_name: &str,
    days: Option<u32>,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    if slot == SLOT_ATTESTATION {
        return Err("the attestation key signs attestations only; nothing was sent".to_owned());
    }
    let name = x509::name(subject_name)?;
    let given = match public_key_file {
        Some(path) => Some(read_public_key(&host.read_file(path)?).ok_or(
            "the file is not an RSA, P-256 or P-384 public key (PEM or DER); nothing was sent",
        )?),
        None => None,
    };
    if days.is_some() {
        confirm(
            host,
            "OVERWRITE-CERTIFICATE",
            &format!("This replaces the certificate of slot {slot:02x} on: {reader}"),
        )?;
    }
    // The management key and the serial number are for the certificate only.
    let store_with = match days {
        Some(days) => {
            let key = ask_management_key(host)?;
            let mut serial = [0; 16];
            host.random(&mut serial)?;
            // Positive, and sixteen octets whatever was drawn (`RFC 5280` §4.1.2.2).
            serial[0] = serial[0] & 0x7f | 0x40;
            Some((key, serial, days))
        }
        None => None,
    };
    let pin: Pin = ask_pin(host)?;
    let now = host.now();
    host.say("if the key waits for a touch, touch it");
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        let subject = public_key(card, version, slot, given.as_ref())?;
        // Before the `PIN`: a wrong management key then costs nothing.
        if let Some((key, ..)) = &store_with {
            unlock(card, version, key)?;
        }
        verify_pin(card, version, &pin)?;
        let body = match &store_with {
            Some((_, serial, days)) => x509::certificate_body(
                serial,
                &name,
                now,
                now + u64::from(*days) * 86_400,
                &subject,
            ),
            None => x509::request_body(&name, &subject),
        };
        let signature = signature(card, slot, &subject, &body)?;
        let der = x509::signed(&body, subject.algorithm, &signature);
        if store_with.is_none() {
            return Ok(pem::encode_as("CERTIFICATE REQUEST", &der));
        }
        let object = object_of(slot);
        let request = put_data(object, &certificate_content(object, &der));
        store(card, &parts(&request, false)?)?;
        Ok(pem::encode(&der))
    })
}
