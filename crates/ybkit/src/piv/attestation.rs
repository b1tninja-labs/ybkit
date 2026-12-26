//! The values of the extensions Yubico puts in a `PIV` attestation certificate
//! (`yubico:piv-attestation§Implementation`).
//!
//! The certificate is `DER` `X.509`; [`find_extension`] locates one of these extensions in it. Each
//! value function takes the content of the extension's `extnValue` octet string. The page does not say
//! whether that wraps a further `DER` type. The example certificate of `yubico:piv-attest` shows
//! the firmware version, policy and form factor bare, and the serial number as a `DER` `INTEGER`;
//! that one example is all that says so.

use super::{PinPolicy, TouchPolicy, ber};
use crate::Error;
use crate::codes::codes;
use crate::management::{self, FormFactor, Line};

/// The arc the extensions of an attestation certificate sit under.
pub const ATTESTATION_OID_ARC: &str = "1.3.6.1.4.1.41482.3";

codes! {
    /// The last arc of each extension, under [`ATTESTATION_OID_ARC`].
    AttestationExtension {
        /// Firmware version.
        FirmwareVersion = 3,
        /// Serial number of the device, "encoded as an integer".
        SerialNumber = 7,
        /// `PIN` and touch policy of the attested key.
        Policy = 8,
        /// Form factor.
        FormFactor = 9,
        /// Present on a `FIPS` certified device, on the certificate in slot `f9` only.
        Fips = 10,
        /// Present on a `CSPN` certified device, on the certificate in slot `f9` only.
        Cspn = 11,
    }
}

/// The content octets of [`ATTESTATION_OID_ARC`] (`X.690` §8.19).
const ARC_CONTENT: [u8; 9] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xc4, 0x0a, 0x03];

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

/// Find one of Yubico's extensions in a `DER` certificate (`RFC 5280` §4.1) and return the content
/// of its `extnValue`, ready for the function that reads that extension. `None` when the
/// certificate does not carry it.
///
/// Only the path to the extensions is read. **Nothing is verified**: not the signature, not the
/// chain, not the other fields. A value read from an unverified certificate proves nothing. Lengths
/// over 65535 are refused, and a length that is not in its shortest form is accepted.
///
/// # Errors
///
/// When the structure on that path is not the one `RFC 5280` gives or is cut short, and
/// [`Error::DuplicateTag`], carrying the extension's last arc, when the extension appears twice
/// (`RFC 5280` §4.2).
pub fn find_extension(
    certificate: &[u8],
    extension: AttestationExtension,
) -> Result<Option<&[u8]>, Error> {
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
    let mut list = only(extensions, SEQUENCE)?;
    let mut found = None;
    while !list.is_empty() {
        let mut entry = take(&mut list, SEQUENCE)?;
        let oid = take(&mut entry, OBJECT_IDENTIFIER)?;
        // `critical` is left out when false.
        if entry.first() == Some(&BOOLEAN) {
            take(&mut entry, BOOLEAN)?;
        }
        let value = only(entry, OCTET_STRING)?;
        if oid.strip_prefix(&ARC_CONTENT) == Some(&[extension.code()])
            && found.replace(value).is_some()
        {
            return Err(Error::DuplicateTag(extension.code()));
        }
    }
    Ok(found)
}

const fn bad(extension: AttestationExtension) -> Error {
    Error::BadValue(extension.code())
}

/// Read the firmware version: major, minor, build.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there are not three bytes.
pub fn parse_firmware_version(value: &[u8]) -> Result<[u8; 3], Error> {
    <[u8; 3]>::try_from(value).map_err(|_| bad(AttestationExtension::FirmwareVersion))
}

/// Read the serial number: a `DER` `INTEGER` (tag `02`, the shortest two's complement form,
/// `X.690` §8.3) that fits 32 bits.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_serial_number(value: &[u8]) -> Result<u32, Error> {
    let error = bad(AttestationExtension::SerialNumber);
    let [0x02, length, content @ ..] = value else {
        return Err(error);
    };
    if usize::from(*length) != content.len() {
        return Err(error);
    }
    let magnitude = match content {
        [] | [0x80..=0xff, ..] | [0x00, 0x00..=0x7f, ..] => return Err(error),
        [0x00, rest @ ..] if !rest.is_empty() => rest,
        all => all,
    };
    if magnitude.len() > 4 {
        return Err(error);
    }
    Ok(magnitude
        .iter()
        .fold(0, |number, &byte| number << 8 | u32::from(byte)))
}

/// Read the two policy bytes. The page lists 1 to 3 for each, so
/// [`PinPolicy::Default`] and [`TouchPolicy::Default`] are refused.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there are not two listed bytes.
pub fn parse_policy(value: &[u8]) -> Result<(PinPolicy, TouchPolicy), Error> {
    let error = bad(AttestationExtension::Policy);
    let &[pin @ 1..=3, touch @ 1..=3] = value else {
        return Err(error);
    };
    PinPolicy::from_code(pin)
        .zip(TouchPolicy::from_code(touch))
        .ok_or(error)
}

/// Read the form-factor byte. The page lists `01` to `05` and `81` to `85`.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_form_factor(value: &[u8]) -> Result<(FormFactor, Line), Error> {
    let error = bad(AttestationExtension::FormFactor);
    let &[byte @ (0x01..=0x05 | 0x81..=0x85)] = value else {
        return Err(error);
    };
    management::form_factor(byte).ok_or(error)
}
