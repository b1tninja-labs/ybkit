//! The data that comes back, without the status word: `yubico:piv-metadata`, `yubico:piv-version`
//! and `yubico:piv-extensions`. An attestation answer is a certificate; the values of its Yubico
//! extensions are read by [`attestation`](super::attestation).

use super::{Instruction, KeyAlgorithm, MetadataTag, Origin, PinPolicy, TouchPolicy, ber};
use crate::Error;

/// Tag of the modulus of an `RSA` public key, as the page's examples show it.
const RSA_MODULUS: u8 = 0x81;
/// Tag of the public exponent of an `RSA` public key.
const RSA_EXPONENT: u8 = 0x82;
/// Tag of the point of an elliptic-curve public key.
const EC_POINT: u8 = 0x86;

/// The two counts of [`MetadataTag::Retries`], in the order the page names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retries {
    /// The retry count.
    pub total: u8,
    /// Tries remaining.
    pub remaining: u8,
}

/// A `GET METADATA` answer. Only the entries that apply to the object are sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    /// Algorithm or type of the key.
    pub algorithm: Option<KeyAlgorithm>,
    /// `PIN` and touch policy.
    pub policy: Option<(PinPolicy, TouchPolicy)>,
    /// Imported or generated.
    pub origin: Option<Origin>,
    /// Public key, as sent; see [`parse_public_key`]. The page calls it `DER`, but its examples
    /// are not a `DER` public key structure.
    pub public_key: Option<Vec<u8>>,
    /// Whether the default value is in place (`PIN`, `PUK` and management key only).
    pub default_value: Option<bool>,
    /// Retry counts (`PIN` and `PUK` only).
    pub retries: Option<Retries>,
}

/// Read a `GET METADATA` answer.
///
/// # Errors
///
/// When an entry is cut short, has a tag the page does not list, appears twice, or
/// ([`Error::BadValue`], carrying the tag) has a width or value the page does not list.
pub fn parse_metadata(mut data: &[u8]) -> Result<Metadata, Error> {
    let mut metadata = Metadata::default();
    while !data.is_empty() {
        let (tag, value) = ber::next(&mut data)?;
        let bad = Error::BadValue(tag);
        let repeated = match MetadataTag::from_code(tag).ok_or(Error::UnknownTag(tag))? {
            MetadataTag::Algorithm => {
                let &[code] = value else {
                    return Err(bad);
                };
                let algorithm = KeyAlgorithm::from_code(code).ok_or(bad)?;
                metadata.algorithm.replace(algorithm).is_some()
            }
            MetadataTag::Policy => {
                let &[pin, touch] = value else {
                    return Err(bad);
                };
                let policy = PinPolicy::from_code(pin)
                    .zip(TouchPolicy::from_code(touch))
                    .ok_or(bad)?;
                metadata.policy.replace(policy).is_some()
            }
            MetadataTag::Origin => {
                let &[code] = value else {
                    return Err(bad);
                };
                let origin = Origin::from_code(code).ok_or(bad)?;
                metadata.origin.replace(origin).is_some()
            }
            MetadataTag::PublicKey => metadata.public_key.replace(value.to_vec()).is_some(),
            MetadataTag::DefaultValue => {
                let &[flag @ 0..=1] = value else {
                    return Err(bad);
                };
                metadata.default_value.replace(flag == 1).is_some()
            }
            MetadataTag::Retries => {
                let &[total, remaining] = value else {
                    return Err(bad);
                };
                let retries = Retries { total, remaining };
                metadata.retries.replace(retries).is_some()
            }
        };
        if repeated {
            return Err(Error::DuplicateTag(tag));
        }
    }
    Ok(metadata)
}

/// A public key as `GET METADATA` sends it. The layout is read from the page's examples (`RSA` 2048
/// and an elliptic curve); that other sizes follow it is an inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKey<'a> {
    /// `RSA`.
    Rsa {
        /// Modulus, with any leading zero it was sent with.
        modulus: &'a [u8],
        /// Public exponent.
        exponent: &'a [u8],
    },
    /// Elliptic curve.
    Ec {
        /// The point, as sent.
        point: &'a [u8],
    },
}

/// Read the value of [`Metadata::public_key`].
///
/// # Errors
///
/// When an entry is cut short, or the entries are not a modulus then an exponent, or one point.
pub fn parse_public_key(mut data: &[u8]) -> Result<PublicKey<'_>, Error> {
    let bad = Error::BadValue(MetadataTag::PublicKey.code());
    let (tag, first) = ber::next(&mut data)?;
    let key = match tag {
        RSA_MODULUS => {
            let (tag, exponent) = ber::next(&mut data)?;
            if tag != RSA_EXPONENT {
                return Err(Error::UnexpectedTag {
                    expected: RSA_EXPONENT,
                    found: tag,
                });
            }
            PublicKey::Rsa {
                modulus: first,
                exponent,
            }
        }
        EC_POINT => PublicKey::Ec { point: first },
        other => return Err(Error::UnknownTag(other)),
    };
    if data.is_empty() { Ok(key) } else { Err(bad) }
}

/// Read a `GET VERSION` answer: major, minor, patch.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the `GET VERSION` instruction byte, when the data is not three
/// bytes.
pub fn parse_version(data: &[u8]) -> Result<[u8; 3], Error> {
    <[u8; 3]>::try_from(data).map_err(|_| Error::BadValue(Instruction::GetVersion.code()))
}

/// Read a `GET SERIAL` answer: four bytes, big-endian.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the `GET SERIAL` instruction byte, when the data is not four bytes.
pub fn parse_serial(data: &[u8]) -> Result<u32, Error> {
    <[u8; 4]>::try_from(data)
        .map(u32::from_be_bytes)
        .map_err(|_| Error::BadValue(Instruction::GetSerial.code()))
}
