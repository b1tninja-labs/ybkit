//! The little `DER` this needs: reading tag, length, value; a public key as `RFC 5280`
//! `SubjectPublicKeyInfo` (`RFC 3279` §2.3.1, `RFC 5480` §2.1.1); a name from its `RFC 4514`
//! string; a self-signed certificate (`RFC 5280` §4.1) and a `PKCS #10` request (`RFC 2986` §4).
//! Identifier octets are those of `X.690` §8.1.2 and `X.680` Table 1.

use ybkit::piv::KeyAlgorithm;
use ybkit::piv::response::PublicKey;

use crate::date::utc;

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const IA5_STRING: u8 = 0x16;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// `[0]` constructed.
const CONTEXT_0: u8 = 0xa0;

// The content octets of the object identifiers used.
/// `rsaEncryption`, 1.2.840.113549.1.1.1.
pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `sha256WithRSAEncryption`, `{ pkcs-1 11 }` (`RFC 4055` §5).
const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// `id-ecPublicKey`, 1.2.840.10045.2.1.
pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1`, 1.2.840.10045.3.1.7.
pub const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1`, 1.3.132.0.34.
pub const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2 (`RFC 5758` §3.2).
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// Take one entry off the front of `data`. Tags of up to three bytes, lengths up to 65535.
pub fn next<'a>(data: &mut &'a [u8]) -> Option<(u32, &'a [u8])> {
    let (&first, mut rest) = data.split_first()?;
    let mut tag = u32::from(first);
    if first & 0x1f == 0x1f {
        for _ in 0..2 {
            let (&byte, after) = rest.split_first()?;
            rest = after;
            tag = tag << 8 | u32::from(byte);
            if byte & 0x80 == 0 {
                break;
            }
        }
        if tag & 0x80 != 0 {
            return None;
        }
    }
    let (&length, rest) = rest.split_first()?;
    let (length, rest) = match (length, rest) {
        (short @ 0..=0x7f, rest) => (usize::from(short), rest),
        (0x81, [low, rest @ ..]) => (usize::from(*low), rest),
        (0x82, [high, low, rest @ ..]) => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        _ => return None,
    };
    let value = rest.get(..length)?;
    *data = &rest[length..];
    Some((tag, value))
}

/// The content of the next entry if it has the tag asked for.
pub fn take<'a>(data: &mut &'a [u8], expected: u8) -> Option<&'a [u8]> {
    let (tag, value) = next(data)?;
    (tag == u32::from(expected)).then_some(value)
}

/// The content of the one entry `data` consists of.
pub fn only(mut data: &[u8], expected: u8) -> Option<&[u8]> {
    let value = take(&mut data, expected)?;
    data.is_empty().then_some(value)
}

/// One entry: the tag's bytes, the length in the fewest octets (`X.690` §10.1), the parts.
/// Nothing here is longer than 65535 bytes; a longer value is refused where it is read.
pub fn tlv(tag: u32, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(length + 6);
    out.extend(tag.to_be_bytes().into_iter().skip_while(|&byte| byte == 0));
    match u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes() {
        [0, low @ 0..=0x7f] => out.push(low),
        [0, low] => out.extend([0x81, low]),
        [high, low] => out.extend([0x82, high, low]),
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(u32::from(SEQUENCE), parts)
}

/// A non-negative `INTEGER` of the magnitude given (`X.690` §8.3).
pub fn integer(magnitude: &[u8]) -> Vec<u8> {
    let zeros = magnitude.iter().take_while(|&&byte| byte == 0).count();
    let magnitude = &magnitude[zeros..];
    let pad: &[u8] = if magnitude.first().is_none_or(|&byte| byte & 0x80 != 0) {
        &[0]
    } else {
        &[]
    };
    tlv(u32::from(INTEGER), &[pad, magnitude])
}

fn oid(content: &[u8]) -> Vec<u8> {
    tlv(u32::from(OID), &[content])
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(u32::from(BIT_STRING), &[&[0], bytes])
}

/// The `SubjectPublicKeyInfo` of a public key as the card sends it.
pub fn public_key_info(algorithm: KeyAlgorithm, key: &PublicKey<'_>) -> Option<Vec<u8>> {
    let curve = match algorithm {
        KeyAlgorithm::EccP256 => Some((SECP256R1, 65)),
        KeyAlgorithm::EccP384 => Some((SECP384R1, 97)),
        _ => None,
    };
    match (*key, curve) {
        (PublicKey::Rsa { modulus, exponent }, None) => {
            let null = tlv(u32::from(NULL), &[]);
            let identifier = sequence(&[&oid(RSA_ENCRYPTION), &null]);
            let value = sequence(&[&integer(modulus), &integer(exponent)]);
            Some(sequence(&[&identifier, &bit_string(&value)]))
        }
        (PublicKey::Ec { point }, Some((curve, length))) => {
            // Uncompressed (`nist:sp800-73pt2-5§3.3.2`, Table 13).
            if point.len() != length || point.first() != Some(&4) {
                return None;
            }
            let identifier = sequence(&[&oid(EC_PUBLIC_KEY), &oid(curve)]);
            Some(sequence(&[&identifier, &bit_string(point)]))
        }
        _ => None,
    }
}

/// A public key to certify: what kind it is, its `SubjectPublicKeyInfo`, and for `RSA` the length
/// of the modulus in bytes.
pub struct Subject {
    pub algorithm: KeyAlgorithm,
    pub info: Vec<u8>,
    pub modulus_length: usize,
}

/// The `subjectPublicKey` of a `SubjectPublicKeyInfo`, its unused-bits octet taken off.
pub fn key_bits(info: &[u8]) -> Option<&[u8]> {
    let mut body = only(info, SEQUENCE)?;
    take(&mut body, SEQUENCE)?;
    only(body, BIT_STRING)?.strip_prefix(&[0])
}

/// Read a `DER` `SubjectPublicKeyInfo` of a kind the card can hold.
pub fn read_public_key_info(der: &[u8]) -> Option<Subject> {
    let mut body = only(der, SEQUENCE)?;
    let mut identifier = take(&mut body, SEQUENCE)?;
    let bits = only(body, BIT_STRING)?;
    let key = bits.strip_prefix(&[0])?;
    let kind = take(&mut identifier, OID)?;
    let (algorithm, modulus_length) = if kind == RSA_ENCRYPTION {
        let mut value = only(key, SEQUENCE)?;
        let modulus = take(&mut value, INTEGER)?;
        let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
        let algorithm = match modulus.len() {
            128 => KeyAlgorithm::Rsa1024,
            256 => KeyAlgorithm::Rsa2048,
            384 => KeyAlgorithm::Rsa3072,
            512 => KeyAlgorithm::Rsa4096,
            _ => return None,
        };
        (algorithm, modulus.len())
    } else if kind == EC_PUBLIC_KEY {
        match only(identifier, OID)? {
            curve if curve == SECP256R1 => (KeyAlgorithm::EccP256, 0),
            curve if curve == SECP384R1 => (KeyAlgorithm::EccP384, 0),
            _ => return None,
        }
    } else {
        return None;
    };
    Some(Subject {
        algorithm,
        info: der.to_vec(),
        modulus_length,
    })
}

/// The attribute types of `RFC 4514` §3, with the content octets of their identifiers.
const ATTRIBUTES: [(&str, &[u8]); 9] = [
    ("CN", &[0x55, 0x04, 0x03]),
    ("L", &[0x55, 0x04, 0x07]),
    ("ST", &[0x55, 0x04, 0x08]),
    ("O", &[0x55, 0x04, 0x0a]),
    ("OU", &[0x55, 0x04, 0x0b]),
    ("C", &[0x55, 0x04, 0x06]),
    ("STREET", &[0x55, 0x04, 0x09]),
    // 0.9.2342.19200300.100.1.25 and .1
    (
        "DC",
        &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19],
    ),
    (
        "UID",
        &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01],
    ),
];

/// The string value of one attribute, its escapes undone (`RFC 4514` §3).
fn unescape(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = text.bytes().peekable();
    if matches!(text.as_bytes().first(), Some(b' ' | b'#')) {
        return None;
    }
    let mut bare_space_last = false;
    while let Some(byte) = bytes.next() {
        bare_space_last = byte == b' ';
        match byte {
            b'"' | b'+' | b';' | b'<' | b'>' | 0 => return None,
            b'\\' => {
                let next = bytes.next()?;
                if b"\\\"+,;<> #=".contains(&next) {
                    out.push(next);
                } else {
                    let high = char::from(next).to_digit(16)?;
                    let low = char::from(bytes.next()?).to_digit(16)?;
                    out.push(u8::try_from(high * 16 + low).ok()?);
                }
            }
            byte => out.push(byte),
        }
    }
    if bare_space_last || out.is_empty() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// The `DER` `Name` of a string such as `CN=Alice,O=Example`. The string's first part is the last
/// of the sequence (`RFC 4514` §2.1). Only one attribute in each part is taken.
pub fn name(text: &str) -> Result<Vec<u8>, String> {
    let bad = || {
        "the subject is not a name such as CN=Alice,O=Example (RFC 4514; CN, L, ST, O, OU, C, \
         STREET, DC, UID; escape a comma as \\,); nothing was sent"
            .to_owned()
    };
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b',' => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    let mut sets = Vec::new();
    for part in parts.iter().rev() {
        let (kind, value) = part.split_once('=').ok_or_else(bad)?;
        let &(kind, identifier) = ATTRIBUTES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(kind))
            .ok_or_else(bad)?;
        let value = unescape(value).ok_or_else(bad)?;
        // `countryName` is two printable characters and `domainComponent` is `IA5`
        // (`RFC 5280` Appendix A.1).
        let string = match kind {
            "C" if value.len() == 2 && value.bytes().all(|b| b.is_ascii_alphabetic()) => {
                PRINTABLE_STRING
            }
            "DC" if value.is_ascii() => IA5_STRING,
            "C" | "DC" => return Err(bad()),
            _ => UTF8_STRING,
        };
        let value = tlv(u32::from(string), &[value.as_bytes()]);
        let pair = sequence(&[&oid(identifier), &value]);
        sets.push(tlv(u32::from(SET), &[&pair]));
    }
    let sets: Vec<&[u8]> = sets.iter().map(Vec::as_slice).collect();
    Ok(sequence(&sets))
}

/// `Time`: `UTCTime` through 2049, `GeneralizedTime` from 2050 (`RFC 5280` §4.1.2.5).
fn time(seconds: u64) -> Vec<u8> {
    let digits: String = utc(seconds).chars().filter(char::is_ascii_digit).collect();
    let (tag, digits) = if &digits[..4] < "2050" {
        (UTC_TIME, &digits[2..])
    } else {
        (GENERALIZED_TIME, &digits[..])
    };
    tlv(u32::from(tag), &[digits.as_bytes(), b"Z"])
}

/// The `AlgorithmIdentifier` of the signature a key of this kind makes here.
pub fn signature_algorithm(algorithm: KeyAlgorithm) -> Vec<u8> {
    match algorithm {
        KeyAlgorithm::EccP256 => sequence(&[&oid(ECDSA_SHA256)]),
        KeyAlgorithm::EccP384 => sequence(&[&oid(ECDSA_SHA384)]),
        _ => sequence(&[&oid(SHA256_WITH_RSA), &tlv(u32::from(NULL), &[])]),
    }
}

/// The `TBSCertificate` of a self-signed certificate with no extensions, which is version 1
/// (`RFC 5280` §4.1.2.1).
pub fn certificate_body(
    serial: &[u8],
    name: &[u8],
    not_before: u64,
    not_after: u64,
    subject: &Subject,
) -> Vec<u8> {
    let validity = sequence(&[&time(not_before), &time(not_after)]);
    sequence(&[
        &integer(serial),
        &signature_algorithm(subject.algorithm),
        name,
        &validity,
        name,
        &subject.info,
    ])
}

/// The `CertificationRequestInfo`, version 0 and no attributes (`RFC 2986` §4.1).
pub fn request_body(name: &[u8], subject: &Subject) -> Vec<u8> {
    let attributes = tlv(u32::from(CONTEXT_0), &[]);
    sequence(&[&integer(&[0]), name, &subject.info, &attributes])
}

/// Body, signature algorithm and signature: a `Certificate` or a `CertificationRequest`.
pub fn signed(body: &[u8], algorithm: KeyAlgorithm, signature: &[u8]) -> Vec<u8> {
    sequence(&[
        body,
        &signature_algorithm(algorithm),
        &bit_string(signature),
    ])
}
