//! Data objects as bytes (`nist:sp800-73pt2-5§3.1.2`, `§3.3.1`), by the names and tags of
//! `yubico:piv-commands` ("Get Data", "Put data"). A file holds the content of the object, without
//! its `53` tag and length.

use zeroize::Zeroize;

use super::card::{
    ask_management_key, ask_pin, fetch, open, parts, refused, send, unlock, verify_pin,
};
use super::certs::{ATTESTATION_OBJECT, get_data, put_data};
use super::x509;
use crate::admin::{Host, confirm};
use crate::openpgp::manage::pem;
use crate::report::hex;

/// The longest content taken, so that every length stays within two bytes.
const LONGEST: usize = 60_000;

/// The named objects and their tags.
const NAMED: [(&str, u32); 21] = [
    ("chuid", 0x005f_c102),
    ("ccc", 0x005f_c107),
    ("authentication", 0x005f_c105),
    ("signature", 0x005f_c10a),
    ("key-management", 0x005f_c10b),
    ("card-authentication", 0x005f_c101),
    ("security-object", 0x005f_c106),
    ("key-history", 0x005f_c10c),
    ("printed", 0x005f_c109),
    ("iris", 0x005f_c121),
    ("facial-image", 0x005f_c108),
    ("fingerprints", 0x005f_c103),
    ("sm-signer", 0x005f_c122),
    ("pairing-code", 0x005f_c123),
    ("discovery", 0x7e),
    ("bitgt", 0x7f61),
    ("attestation", 0x005f_ff01),
    ("admin-data", 0x005f_ff00),
    ("mscmap", 0x005f_ff10),
    ("msroots1", 0x005f_ff11),
    ("msroots2", 0x005f_ff12),
];

/// One object, by its tag.
#[derive(Debug, Clone, Copy)]
pub struct Object(u32);

impl Object {
    /// A name, or a tag in hexadecimal: `5FC1xx`, or Yubico's vendor range `5FFFxx`.
    pub fn parse(word: &str) -> Option<Self> {
        if let Some(&(_, tag)) = NAMED.iter().find(|(name, _)| *name == word) {
            return Some(Self(tag));
        }
        let tag = u32::from_str_radix(word, 16).ok()?;
        let data = (0x005f_c101..=0x005f_c123).contains(&tag);
        let vendor = (0x005f_ff00..=0x005f_ffff).contains(&tag);
        (word.len() == 6 && (data || vendor)).then_some(Self(tag))
    }

    /// Whether reading needs the `PIN`: printed information, iris, facial image, fingerprints.
    const fn needs_pin(self) -> bool {
        matches!(
            self.0,
            0x005f_c109 | 0x005f_c121 | 0x005f_c108 | 0x005f_c103
        )
    }

    /// The discovery object and the biometric template come as themselves, not inside `53`.
    const fn bare(self) -> bool {
        matches!(self.0, 0x7e | 0x7f61)
    }

    /// The objects read as certificates, without a `PIN`: those of the key slots, of the
    /// attestation and of the secure messaging signer (`nist:sp800-73pt1-5`).
    const fn holds_certificate(self) -> bool {
        matches!(
            self.0,
            0x005f_c105 | 0x005f_c10a | 0x005f_c10b | 0x005f_c101 | 0x005f_c10d
                ..=0x005f_c120 | 0x005f_c122 | ATTESTATION_OBJECT
        )
    }

    /// "The `YubiKey` will not allow putting data" for these; the printed object is one `Yubico`
    /// uses itself.
    const fn writable(self) -> bool {
        !self.bare() && self.0 != 0x005f_c109
    }
}

/// Whether `content` is that of a certificate object: the certificate (`70`), then at most
/// "not compressed" (`71 00`), the empty check (`FE`) and, for the secure messaging signer, its
/// intermediate certificate (`7F21`).
fn certificate_object(object: Object, content: &[u8]) -> bool {
    let mut rest = content;
    if !x509::take(&mut rest, 0x70).is_some_and(pem::is_certificate) {
        return false;
    }
    while !rest.is_empty() {
        let fine = match x509::next(&mut rest) {
            Some((0x71, value)) => value == [0],
            Some((0xfe, value)) => value.is_empty(),
            Some((0x7f21, _)) => object.0 == 0x005f_c122,
            _ => false,
        };
        if !fine {
            return false;
        }
    }
    true
}

pub fn export(
    object: Object,
    file: Option<&str>,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    // What the `PIN` protects may hold a secret (a protected management key is kept in one), so it
    // is not printed.
    if object.needs_pin() && file.is_none() {
        return Err(
            "this object needs the PIN to be read; name a new file for it. Nothing was sent"
                .to_owned(),
        );
    }
    let request = get_data(object.0)?;
    let pin = if object.needs_pin() {
        Some(ask_pin(host)?)
    } else {
        None
    };
    let mut content = Vec::new();
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        if let Some(pin) = &pin {
            verify_pin(card, version, pin)?;
        }
        match fetch(card, &request, "GET DATA")? {
            (data, 0x9000) => {
                content = if object.bare() {
                    data
                } else {
                    x509::only(&data, 0x53)
                        .ok_or("GET DATA: the answer is not a data object")?
                        .to_vec()
                };
                Ok(String::new())
            }
            (_, 0x6a82) => Err("the card holds no such object".to_owned()),
            (_, status) => Err(format!("GET DATA: the card answered {status:04X}")),
        }
    })?;
    match file {
        Some(path) => {
            host.write_new_file(path, &content)?;
            Ok(format!("{} bytes written", content.len()))
        }
        None => Ok(hex(&content)),
    }
}

pub fn import(
    object: Object,
    file: &str,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    if !object.writable() {
        return Err("that object is not one to write; nothing was sent".to_owned());
    }
    let content = host.read_file(file)?;
    if content.is_empty() || content.len() > LONGEST {
        return Err(format!(
            "the file must hold 1 to {LONGEST} bytes; nothing was sent"
        ));
    }
    if object.holds_certificate() && !certificate_object(object, &content) {
        return Err(
            "that object is read as a certificate, without a PIN, and the file is not the content \
             of a certificate object (70 with an X.509 certificate, then 71 00 and FE 00); \
             `piv certificates import` takes a certificate. Nothing was sent"
                .to_owned(),
        );
    }
    let (word, loss) = if object.0 == ATTESTATION_OBJECT {
        (
            "REPLACE-ATTESTATION-CERTIFICATE",
            format!(
                "This replaces the attestation certificate on: {reader}\nThe one from the \
                 factory can NEVER be restored, not even by a reset"
            ),
        )
    } else {
        (
            "OVERWRITE-OBJECT",
            format!(
                "This replaces the data object {:06x} on: {reader}",
                object.0
            ),
        )
    };
    confirm(host, word, &loss)?;
    let key = ask_management_key(host)?;
    // What is written to an object can be a secret, such as a protected management key.
    let mut request = put_data(object.0, &content);
    let framed = parts(&request, false);
    request.data.zeroize();
    let request = framed?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        unlock(card, version, &key)?;
        match send(card, &request, "store object")?.1 {
            0x9000 => Ok("the data object is stored".to_owned()),
            status => Err(refused("store object", status)),
        }
    })
}
