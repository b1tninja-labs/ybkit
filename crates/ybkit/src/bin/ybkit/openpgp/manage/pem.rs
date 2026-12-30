//! One certificate as a file: `DER`, or the textual encoding of `RFC 7468` (`§2`, `§5`) over
//! base64 (`RFC 4648` `§4`). A file to be stored must have the shape of a certificate
//! ([`is_certificate`]); no name, date or signature in it is checked.

use std::fmt::Write as _;

use crate::piv_manage::x509::{self, BIT_STRING, INTEGER, OID, SEQUENCE};

/// The longest file taken. The longest certificate any command line allows is far shorter.
pub const FILE_LIMIT: usize = 64 * 1024;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The `DER` bytes of the one certificate in `file`.
pub fn certificate(file: &[u8]) -> Result<Vec<u8>, String> {
    if file.len() > FILE_LIMIT {
        return Err(format!("the file is longer than {FILE_LIMIT} bytes"));
    }
    let other = "it is not an X.509 certificate (a key, a request or a PKCS #12 file is not one)";
    if is_sequence(file) {
        return if is_certificate(file) {
            Ok(file.to_vec())
        } else {
            Err(format!("the file is DER, but {other}"))
        };
    }
    let text = std::str::from_utf8(file)
        .map_err(|_| "the file is neither a DER certificate nor PEM text (UTF-8)")?;
    // `§5.2` allows explanatory text around the boundaries.
    let mut lines = text.trim_start_matches('\u{feff}').split(['\r', '\n']);
    if !lines.by_ref().any(|line| line.trim_end() == BEGIN) {
        return Err("the file has no DER certificate and no BEGIN CERTIFICATE line".to_owned());
    }
    let mut body = String::new();
    loop {
        let line = lines.next().ok_or("the file has no END CERTIFICATE line")?;
        if line.trim_end() == END {
            break;
        }
        body.extend(line.chars().filter(|c| !c.is_ascii_whitespace()));
    }
    if lines.any(|line| line.starts_with("-----BEGIN")) {
        return Err("the file holds more than one PEM block; give one certificate".to_owned());
    }
    let der = decode(body.as_bytes()).ok_or("the text between the PEM lines is not base64")?;
    if is_certificate(&der) {
        Ok(der)
    } else {
        Err(format!(
            "the PEM block does not hold one DER certificate: {other}"
        ))
    }
}

/// Whether `bytes` have the shape of a `Certificate` (`RFC 5280` §4.1): `tbsCertificate` with its
/// required fields, `signatureAlgorithm` and a `BIT STRING` signature, and nothing else. What is
/// stored as a certificate can be read without a `PIN`, so a key must not pass for one.
pub fn is_certificate(bytes: &[u8]) -> bool {
    is_sequence(bytes) && shape(bytes).is_some()
}

/// `AlgorithmIdentifier`, by what it starts with.
fn algorithm(data: &mut &[u8]) -> Option<()> {
    let mut content = x509::take(data, SEQUENCE)?;
    x509::take(&mut content, OID).map(drop)
}

/// `UTCTime` or `GeneralizedTime`.
fn time(data: &mut &[u8]) -> Option<()> {
    matches!(x509::next(data)?.0, 0x17 | 0x18).then_some(())
}

fn shape(der: &[u8]) -> Option<()> {
    let mut certificate = x509::only(der, SEQUENCE)?;
    let mut body = x509::take(&mut certificate, SEQUENCE)?;
    algorithm(&mut certificate)?;
    x509::only(certificate, BIT_STRING)?;

    let (mut tag, mut value) = x509::next(&mut body)?;
    // `[0]` `version`, left out for version 1.
    if tag == 0xa0 {
        x509::only(value, INTEGER)?;
        (tag, value) = x509::next(&mut body)?;
    }
    // `serialNumber`, `signature`, `issuer`, `validity`, `subject`, `subjectPublicKeyInfo`.
    if tag != u32::from(INTEGER) || value.is_empty() {
        return None;
    }
    algorithm(&mut body)?;
    x509::take(&mut body, SEQUENCE)?;
    let mut validity = x509::take(&mut body, SEQUENCE)?;
    time(&mut validity)?;
    time(&mut validity)?;
    x509::take(&mut body, SEQUENCE)?;
    let mut key = x509::take(&mut body, SEQUENCE)?;
    algorithm(&mut key)?;
    x509::only(key, BIT_STRING)?;
    // `issuerUniqueID`, `subjectUniqueID` and `extensions`, each at most once, in this order.
    for optional in [0x81, 0x82, 0xa3] {
        let mut rest = body;
        if x509::next(&mut rest).is_some_and(|(tag, _)| tag == optional) {
            body = rest;
        }
    }
    (validity.is_empty() && body.is_empty()).then_some(())
}

/// Whether `bytes` are one `DER` `SEQUENCE` and nothing after it, its length in the fewest
/// octets (`X.690` §10.1). A certificate is one (`RFC 5280` §4.1).
pub fn is_sequence(bytes: &[u8]) -> bool {
    let (length, content) = match bytes {
        [0x30, length @ 0..=0x7f, rest @ ..] | [0x30, 0x81, length @ 0x80..=0xff, rest @ ..] => {
            (usize::from(*length), rest)
        }
        [0x30, 0x82, high @ 1..=0xff, low, rest @ ..] => {
            (usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return false,
    };
    length == content.len()
}

/// Strict base64: padded, no other character, pad bits zero (`RFC 4648` §3.2, §3.3, §3.5).
pub fn decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let padding = text.iter().rev().take_while(|&&c| c == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut held) = (0_u32, 0_u32);
    for &c in &text[..text.len() - padding] {
        let value = ALPHABET.iter().position(|&a| a == c)?;
        bits = (bits << 6 | u32::try_from(value).ok()?) & 0x00ff_ffff;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held).to_be_bytes()[3]);
        }
    }
    (bits & ((1 << held) - 1) == 0).then_some(out)
}

/// The strict textual encoding (`RFC 7468` §3, figure 3): lines of 64 characters.
pub fn encode(der: &[u8]) -> String {
    encode_as("CERTIFICATE", der)
}

/// The same under another label (`RFC 7468` §7, §13).
pub fn encode_as(label: &str, der: &[u8]) -> String {
    let mut body = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes(group);
        for (at, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            body.push(if at <= chunk.len() {
                ALPHABET[usize::from((group >> shift).to_be_bytes()[3] & 0x3f)]
            } else {
                b'='
            });
        }
    }
    let mut text = format!("-----BEGIN {label}-----\n");
    for line in body.chunks(64) {
        let _ = writeln!(text, "{}", String::from_utf8_lossy(line));
    }
    let _ = write!(text, "-----END {label}-----");
    text
}

/// The smallest thing shaped like a certificate, with a signature of `extra` bytes more. Invented.
#[cfg(test)]
pub fn sample(extra: usize) -> Vec<u8> {
    use crate::piv_manage::x509::tlv;
    let algorithm = tlv(0x30, &[&tlv(0x06, &[&[0x2a, 3]])]);
    let name = tlv(0x30, &[]);
    let time = tlv(0x17, &[b"010101000000Z"]);
    let validity = tlv(0x30, &[&time, &time]);
    let key = tlv(0x30, &[&algorithm, &tlv(0x03, &[&[0, 1]])]);
    let body = tlv(
        0x30,
        &[
            &tlv(0x02, &[&[1]]),
            &algorithm,
            &name,
            &validity,
            &name,
            &key,
        ],
    );
    let signature = tlv(0x03, &[&vec![0; 1 + extra]]);
    tlv(0x30, &[&body, &algorithm, &signature])
}

/// What is a `DER` `SEQUENCE` and no certificate: a `PKCS #8` key, a certification request and the
/// outside of a `PKCS #12` file.
#[cfg(test)]
pub fn not_certificates() -> [Vec<u8>; 3] {
    use crate::piv_manage::x509::{self, tlv};
    let algorithm = tlv(0x30, &[&tlv(0x06, &[x509::EC_PUBLIC_KEY])]);
    let zero = tlv(0x02, &[&[0]]);
    let key = tlv(0x30, &[&zero, &algorithm, &tlv(0x04, &[&[0x11; 32]])]);
    let subject = x509::Subject {
        algorithm: ybkit::piv::KeyAlgorithm::EccP256,
        info: tlv(0x30, &[&algorithm, &tlv(0x03, &[&[0, 4]])]),
        modulus_length: 0,
    };
    let request = x509::signed(
        &x509::request_body(&x509::name("CN=A").unwrap(), &subject),
        subject.algorithm,
        &[1],
    );
    let pfx = tlv(
        0x30,
        &[&tlv(0x02, &[&[3]]), &tlv(0x30, &[&key]), &tlv(0x30, &[])],
    );
    [key, request, pfx]
}

#[cfg(test)]
mod tests {
    use super::{certificate, decode, encode, is_sequence, not_certificates, sample};

    #[test]
    fn base64_gives_and_takes_the_vectors_of_rfc_4648() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(decode(coded.as_bytes()).as_deref(), Some(plain.as_bytes()));
            let text = encode(plain.as_bytes());
            let body: String = text.lines().filter(|l| !l.starts_with('-')).collect();
            assert_eq!(body, coded);
        }
        for bad in ["Zg=", "Zg", "Z===", "Zh==", "Zm9!", "Zg==Zg==", "===="] {
            assert_eq!(decode(bad.as_bytes()), None, "{bad}");
        }
    }

    /// A certificate of some 200 bytes.
    fn der() -> Vec<u8> {
        sample(100)
    }

    #[test]
    fn a_key_a_request_or_a_pfx_is_not_taken_for_a_certificate() {
        for der in not_certificates() {
            assert!(is_sequence(&der), "{der:02x?}");
            for file in [der.clone(), encode(&der).into_bytes()] {
                assert!(certificate(&file).is_err(), "{der:02x?}");
            }
        }
    }

    #[test]
    fn a_certificate_comes_back_from_its_text_with_any_line_ending() {
        let text = encode(&der());
        assert!(text.lines().all(|line| line.len() <= 64));
        for file in [
            text.clone(),
            text.replace('\n', "\r\n"),
            text.replace('\n', "\r"),
            format!("\u{feff}{text}\n"),
            format!("Subject: x\n{text}\nafter\n"),
        ] {
            assert_eq!(certificate(file.as_bytes()), Ok(der()), "{file}");
        }
        assert_eq!(certificate(&der()), Ok(der()));
    }

    #[test]
    fn anything_but_one_certificate_is_refused() {
        let text = encode(&der());
        for file in [
            format!("{text}\n{text}"),
            text.replace("-----END CERTIFICATE-----", ""),
            text.replace("CERTIFICATE", "PRIVATE KEY"),
            encode(&[1, 2, 3]),
        ] {
            assert!(certificate(file.as_bytes()).is_err(), "{file}");
        }
        let mut trailing = der();
        trailing.push(0);
        assert!(certificate(&trailing).is_err());
        assert!(certificate(&vec![b' '; super::FILE_LIMIT + 1]).is_err());
        // Lengths not in their shortest form, and indefinite length.
        for bytes in [
            &[0x30, 0x81, 1, 0][..],
            &[0x30, 0x82, 0, 1, 0],
            &[0x30, 0x80, 0, 0],
            &[0x30, 2, 0],
        ] {
            assert!(!is_sequence(bytes), "{bytes:02x?}");
        }
    }
}
