//! The little of `DER` `X.509` that the two attestation modules read: the path to an extension, and
//! an `INTEGER` inside one.

use crate::Error;
use crate::piv::ber;

// Identifier octets (`X.690` §8.1.2, universal tag numbers from `X.680` §8.6 Table 1).
const BOOLEAN: u8 = 0x01;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// `extensions [3] EXPLICIT` of `TBSCertificate` (`RFC 5280` §4.1).
const EXTENSIONS: u8 = 0xa3;

/// Take one entry off the front of `data` and require its identifier octet.
fn take<'a>(data: &mut &'a [u8], expected: u8) -> Result<&'a [u8], Error> {
    let (found, value) = ber::next(data)?;
    if found == expected {
        Ok(value)
    } else {
        Err(Error::UnexpectedTag { expected, found })
    }
}

/// The content of the one entry `data` consists of.
fn only(mut data: &[u8], expected: u8) -> Result<&[u8], Error> {
    let value = take(&mut data, expected)?;
    if data.is_empty() {
        Ok(value)
    } else {
        Err(Error::BadValue(expected))
    }
}

/// The content of the `extnValue` of the extension whose identifier is `arc`, then the one arc
/// `last`, in a `DER` certificate (`RFC 5280` §4.1). `arc` is the content octets of an object
/// identifier. The public functions that call this say what is and is not checked.
pub(crate) fn find_extension<'a>(
    certificate: &'a [u8],
    arc: &[u8],
    last: u8,
) -> Result<Option<&'a [u8]>, Error> {
    let mut outer = only(certificate, SEQUENCE)?;
    let mut fields = take(&mut outer, SEQUENCE)?;
    let mut extensions = None;
    while !fields.is_empty() {
        let (tag, value) = ber::next(&mut fields)?;
        if tag == EXTENSIONS && extensions.replace(value).is_some() {
            return Err(Error::BadValue(EXTENSIONS));
        }
    }
    let Some(extensions) = extensions else {
        return Ok(None);
    };
    let mut entries = only(extensions, SEQUENCE)?;
    let mut found = None;
    while !entries.is_empty() {
        let mut entry = take(&mut entries, SEQUENCE)?;
        let oid = take(&mut entry, OBJECT_IDENTIFIER)?;
        // `critical` is left out when false.
        if entry.first() == Some(&BOOLEAN) {
            take(&mut entry, BOOLEAN)?;
        }
        let value = only(entry, OCTET_STRING)?;
        if oid.strip_prefix(arc) == Some(&[last]) && found.replace(value).is_some() {
            return Err(Error::DuplicateTag(last));
        }
    }
    Ok(found)
}

/// A `DER` `INTEGER` (tag `02`, the shortest two's complement form, `X.690` §8.3) that is not
/// negative and fits 32 bits.
pub(crate) fn integer(value: &[u8]) -> Option<u32> {
    let [0x02, length, content @ ..] = value else {
        return None;
    };
    if usize::from(*length) != content.len() {
        return None;
    }
    let magnitude = match content {
        [] | [0x80..=0xff, ..] | [0x00, 0x00..=0x7f, ..] => return None,
        [0x00, rest @ ..] if !rest.is_empty() => rest,
        all => all,
    };
    if magnitude.len() > 4 {
        return None;
    }
    Some(
        magnitude
            .iter()
            .fold(0, |number, &byte| number << 8 | u32::from(byte)),
    )
}
