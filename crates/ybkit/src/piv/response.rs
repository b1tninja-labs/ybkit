//! The data that comes back (`yubico:piv-extensions`), without the status word.
//!
//! No page gives a layout for the `GET VERSION` answer, so it is not read here. An attestation
//! answer is a certificate; the values of its Yubico extensions are read by
//! [`attestation`](super::attestation).

use super::{MetadataTag, ber};
use crate::Error;

/// A `GET METADATA` answer. Only the entries that apply to the object are sent. The page gives no
/// widths or value codes, so every value is left as its bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    /// Algorithm or type of the key.
    pub algorithm: Option<Vec<u8>>,
    /// `PIN` and touch policy (keys only).
    pub policy: Option<Vec<u8>>,
    /// Imported or generated.
    pub origin: Option<Vec<u8>>,
    /// Public key.
    pub public_key: Option<Vec<u8>>,
    /// Whether the default value is in place (`PIN`, `PUK` and management key only).
    pub default_value: Option<Vec<u8>>,
    /// Retries left (`PIN` and `PUK` only).
    pub retries: Option<Vec<u8>>,
}

/// Read a `GET METADATA` answer.
///
/// # Errors
///
/// When an entry is cut short, has a tag the page does not list, or appears twice.
pub fn parse_metadata(mut data: &[u8]) -> Result<Metadata, Error> {
    let mut metadata = Metadata::default();
    while !data.is_empty() {
        let (tag, value) = ber::next(&mut data)?;
        let field = match MetadataTag::from_code(tag).ok_or(Error::UnknownTag(tag))? {
            MetadataTag::Algorithm => &mut metadata.algorithm,
            MetadataTag::Policy => &mut metadata.policy,
            MetadataTag::Origin => &mut metadata.origin,
            MetadataTag::PublicKey => &mut metadata.public_key,
            MetadataTag::DefaultValue => &mut metadata.default_value,
            MetadataTag::Retries => &mut metadata.retries,
        };
        if field.replace(value.to_vec()).is_some() {
            return Err(Error::DuplicateTag(tag));
        }
    }
    Ok(metadata)
}

/// Read a `GET SERIAL` answer: four bytes, big-endian.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the `GET SERIAL` instruction byte, when the data is not four bytes.
pub fn parse_serial(data: &[u8]) -> Result<u32, Error> {
    <[u8; 4]>::try_from(data)
        .map(u32::from_be_bytes)
        .map_err(|_| Error::BadValue(super::Instruction::GetSerial.code()))
}
