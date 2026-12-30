//! Yubico's `IMPORT ASYMMETRIC KEY` (`yubico:piv-extensions`), built by `ybkit`, from an
//! unencrypted private key file: `PKCS #8` (`RFC 5958` §2), `EC` (`RFC 5915` §3) or `RSA`
//! (`RFC 8017` §A.1.2), as `DER` or `PEM` (`RFC 7468`).
//!
//! **Inferred, stated by no page read:** that each `RSA` value is half the modulus long and the
//! `EC` scalar the width of the curve's order, filled with zeros in front; that the device takes
//! the exponent to be 65537, since there is no tag for it, so any other is refused; the two and
//! three byte lengths; and the command chaining.

use ybkit::piv::command::{PrivateKey, import_key};
use ybkit::piv::response::{PublicKey, parse_public_key};
use ybkit::piv::{KeyAlgorithm, SLOT_ATTESTATION};
use zeroize::{Zeroize, Zeroizing};

use super::Policies;
use super::card::{METADATA_SINCE, ask_management_key, open, parts, refused, send, unlock};
use super::certs::pem_block;
use super::keys::{key_metadata, policies_fit, policy_difference, public_key_pem};
use super::x509::{self, BIT_STRING, INTEGER, OCTET_STRING, OID, SEQUENCE};
use crate::admin::{Host, confirm};

/// The only public exponent imported.
const EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

type Secret = Zeroizing<Vec<u8>>;

/// A private key read from a file, with what the card can be checked against.
enum Parsed {
    Rsa {
        algorithm: KeyAlgorithm,
        modulus: Vec<u8>,
        /// `p`, `q`, `dP`, `dQ`, `qInv`.
        values: [Secret; 5],
    },
    Ec {
        algorithm: KeyAlgorithm,
        scalar: Secret,
        point: Option<Vec<u8>>,
    },
}

/// The magnitude of a non-negative `INTEGER`'s content.
fn magnitude(content: &[u8]) -> Option<&[u8]> {
    let first = content.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let zeros = content.iter().take_while(|&&byte| byte == 0).count();
    Some(&content[zeros..])
}

/// `value` filled out with zeros in front to `width` bytes.
fn filled(value: &[u8], width: usize) -> Option<Secret> {
    let mut out = Zeroizing::new(vec![0; width]);
    let at = width.checked_sub(value.len())?;
    out[at..].copy_from_slice(value);
    Some(out)
}

/// `RSAPrivateKey`, two primes.
fn rsa(der: &[u8]) -> Option<Parsed> {
    let mut body = x509::only(der, SEQUENCE)?;
    if x509::take(&mut body, INTEGER)? != [0] {
        return None;
    }
    let mut next = || magnitude(x509::take(&mut body, INTEGER)?);
    let modulus = next()?;
    if next()? != EXPONENT {
        return None;
    }
    let _private_exponent = next()?;
    let algorithm = match modulus.len() {
        128 => KeyAlgorithm::Rsa1024,
        256 => KeyAlgorithm::Rsa2048,
        384 => KeyAlgorithm::Rsa3072,
        512 => KeyAlgorithm::Rsa4096,
        _ => return None,
    };
    let half = modulus.len() / 2;
    let values = [
        filled(next()?, half)?,
        filled(next()?, half)?,
        filled(next()?, half)?,
        filled(next()?, half)?,
        filled(next()?, half)?,
    ];
    body.is_empty().then(|| Parsed::Rsa {
        algorithm,
        modulus: modulus.to_vec(),
        values,
    })
}

fn curve(identifier: &[u8]) -> Option<(KeyAlgorithm, usize)> {
    if identifier == x509::SECP256R1 {
        Some((KeyAlgorithm::EccP256, 32))
    } else if identifier == x509::SECP384R1 {
        Some((KeyAlgorithm::EccP384, 48))
    } else {
        None
    }
}

/// `ECPrivateKey`. `named` is the curve a `PKCS #8` wrapper gave.
fn ec(der: &[u8], named: Option<&[u8]>) -> Option<Parsed> {
    let mut body = x509::only(der, SEQUENCE)?;
    if x509::take(&mut body, INTEGER)? != [1] {
        return None;
    }
    let scalar = x509::take(&mut body, OCTET_STRING)?;
    let (mut inside, mut point) = (None, None);
    while !body.is_empty() {
        match x509::next(&mut body)? {
            (0xa0, value) => inside = Some(x509::only(value, OID)?),
            (0xa1, value) => {
                point = Some(x509::only(value, BIT_STRING)?.strip_prefix(&[0])?.to_vec());
            }
            _ => return None,
        }
    }
    if named.is_some() && inside.is_some() && named != inside {
        return None;
    }
    let (algorithm, width) = curve(named.or(inside)?)?;
    Some(Parsed::Ec {
        algorithm,
        scalar: filled(scalar, width)?,
        point,
    })
}

/// `OneAsymmetricKey`, or the older `PrivateKeyInfo`.
fn pkcs8(der: &[u8]) -> Option<Parsed> {
    let mut body = x509::only(der, SEQUENCE)?;
    x509::take(&mut body, INTEGER)?;
    let mut identifier = x509::take(&mut body, SEQUENCE)?;
    let key = x509::take(&mut body, OCTET_STRING)?;
    let kind = x509::take(&mut identifier, OID)?;
    if kind == x509::RSA_ENCRYPTION {
        rsa(key)
    } else if kind == x509::EC_PUBLIC_KEY {
        ec(key, Some(x509::only(identifier, OID)?))
    } else {
        None
    }
}

/// The `PEM` blocks of `file` that say they hold a private key.
fn private_key_blocks(file: &[u8]) -> usize {
    file.split(|&byte| byte == b'\r' || byte == b'\n')
        .filter_map(|line| {
            let line = line.trim_ascii_end();
            let start = line.windows(11).position(|at| at == b"-----BEGIN ")?;
            Some(&line[start..])
        })
        .filter(|line| line.ends_with(b"PRIVATE KEY-----"))
        .count()
}

fn read_private_key(file: &[u8]) -> Result<Parsed, String> {
    if private_key_blocks(file) > 1 {
        return Err(
            "the file holds more than one private key; give the one to import. Nothing was sent"
                .to_owned(),
        );
    }
    let parsed = if let Some(der) = pem_block(file, "PRIVATE KEY") {
        pkcs8(&der)
    } else if let Some(der) = pem_block(file, "EC PRIVATE KEY") {
        ec(&der, None)
    } else if let Some(der) = pem_block(file, "RSA PRIVATE KEY") {
        rsa(&der)
    } else {
        pkcs8(file).or_else(|| rsa(file)).or_else(|| ec(file, None))
    };
    let parsed = parsed.ok_or_else(|| {
        "the file is not an unencrypted RSA (1024 to 4096 bits, exponent 65537), P-256 or P-384 \
         private key in DER or PEM; nothing was sent"
            .to_owned()
    })?;
    // The card reports its point uncompressed, so no other form could be compared with it after
    // the slot has been written (`RFC 5480` §2.2: `04`, or `02` and `03` compressed).
    if let Parsed::Ec {
        scalar,
        point: Some(point),
        ..
    } = &parsed
    {
        if point.first() != Some(&4) || point.len() != 1 + 2 * scalar.len() {
            return Err(
                "the public key in the file is not an uncompressed point; rewrite the file with \
                 one (or without a public key). Nothing was sent"
                    .to_owned(),
            );
        }
    }
    Ok(parsed)
}

/// Whether the public key the card reports is the one of the file, where the file has one.
fn same_key(parsed: &Parsed, sent: &[u8]) -> bool {
    match (parsed, parse_public_key(sent)) {
        (Parsed::Rsa { modulus, .. }, Ok(PublicKey::Rsa { modulus: found, .. })) => {
            found.strip_prefix(&[0]).unwrap_or(found) == modulus.as_slice()
        }
        (Parsed::Ec { point, .. }, Ok(PublicKey::Ec { point: found })) => {
            point.as_ref().is_none_or(|point| point.as_slice() == found)
        }
        _ => false,
    }
}

pub fn import(
    slot: u8,
    file: &str,
    policies: Policies,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let bytes = Zeroizing::new(host.read_file(file)?);
    let parsed = read_private_key(&bytes)?;
    let (word, loss) = if slot == SLOT_ATTESTATION {
        (
            "REPLACE-ATTESTATION-KEY",
            format!(
                "This replaces the attestation key on: {reader}\nThe one from the factory can \
                 NEVER be restored, not even by a reset"
            ),
        )
    } else {
        (
            "OVERWRITE-KEY",
            format!(
                "This imports a key into slot {slot:02x} on: {reader}\nA key already there is \
                 destroyed"
            ),
        )
    };
    confirm(host, word, &loss)?;
    let management = ask_management_key(host)?;
    let (algorithm, key) = match &parsed {
        Parsed::Rsa {
            algorithm,
            values: [p, q, dp, dq, qinv],
            ..
        } => (*algorithm, PrivateKey::Rsa { p, q, dp, dq, qinv }),
        Parsed::Ec {
            algorithm, scalar, ..
        } => (*algorithm, PrivateKey::Ec { s: scalar }),
    };
    let mut request = import_key(slot, algorithm.code(), &key, policies.pin, policies.touch)
        .map_err(|error| format!("the key: {error}"))?;
    let request_parts = parts(&request, false);
    request.data.zeroize();
    let request = request_parts?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        policies_fit(version, policies)?;
        unlock(card, version, &management)?;
        let status = send(card, &request, "import key")?.1;
        if status != 0x9000 {
            return Err(refused("import key", status));
        }
        let done = format!("the key is imported into slot {slot:02x}");
        if version < METADATA_SINCE {
            return Ok(done);
        }
        let found = key_metadata(card, slot).map_err(|error| format!("{done}, but {error}"))?;
        let Some(sent) = &found.public_key else {
            return Err(format!("{done}, but the card reports no public key for it"));
        };
        if !same_key(&parsed, sent) {
            return Err(format!(
                "{done}, but the card's public key is NOT the one of the file; do not use it"
            ));
        }
        if let Some(difference) = policy_difference(&found, policies) {
            return Err(format!(
                "{done}, but not with the policy asked for: {difference}"
            ));
        }
        Ok(format!("{done}\n{}", public_key_pem(algorithm, sent)?))
    })
}
