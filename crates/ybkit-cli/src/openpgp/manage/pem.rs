//! One certificate as a file: `DER`, or the textual encoding of `RFC 7468` (`§2`, `§5`) over
//! base64 (`RFC 4648` `§4`). Only the outer `DER` `SEQUENCE` and its length are looked at.

use std::fmt::Write as _;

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
    if is_sequence(file) {
        return Ok(file.to_vec());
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
    if is_sequence(&der) {
        Ok(der)
    } else {
        Err("the PEM block does not hold one DER certificate".to_owned())
    }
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

#[cfg(test)]
mod tests {
    use super::{certificate, decode, encode, is_sequence};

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

    /// A `SEQUENCE` of 200 bytes.
    fn der() -> Vec<u8> {
        let mut der = vec![0x30, 0x81, 200];
        der.extend(0..200);
        der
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
