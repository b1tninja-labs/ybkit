//! The values of the extensions Yubico puts in an `OpenPGP` attestation statement
//! (`yubico:pgp-attestation`, "Implementation").
//!
//! The statement is a `DER` `X.509` certificate, read back with
//! [`get_certificate`](super::get_certificate). [`find_extension`] locates one of these extensions
//! in it, and each value function takes what that returns.
//!
//! The page gives each extension a type, and `RFC 5280` §4.1 says `extnValue` holds the `DER`
//! encoding of a value of the extension's type. The name and the integers are read only that way.
//! An octet string is also taken bare: the example `PIV` certificate of `yubico:piv-attest` puts
//! its bytes straight into `extnValue`, and no page read shows an `OpenPGP` statement. Every octet
//! string here has one width, so the two forms cannot be confused.
//!
//! [`AttestationExtension::Fips`] and [`AttestationExtension::Cspn`] have no value function: the
//! page gives their width and no meaning for the byte.
//!
//! **Nothing is verified.** The page also warns that the name, fingerprint and generation date can
//! be overwritten with `PW3`, so a verifier must not trust them even in a verified statement.

use super::{AttestationExtension, FINGERPRINT_LENGTH, KeySource, TouchPolicy};
use crate::management::{self, FormFactor, Line};
use crate::piv::ber;
use crate::{Error, x509};

/// The content octets of [`ATTESTATION_OID_ARC`](super::ATTESTATION_OID_ARC) (`X.690` §8.19).
const ARC_CONTENT: [u8; 9] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xc4, 0x0a, 0x05];

// Identifier octets (`X.690` §8.1.2, universal tag numbers from `X.680` §8.6 Table 1).
const OCTET_STRING: u8 = 0x04;
const UTF8_STRING: u8 = 0x0c;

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
    x509::find_extension(certificate, &ARC_CONTENT, extension.code())
}

const fn bad(extension: AttestationExtension) -> Error {
    Error::BadValue(extension.code())
}

/// The `N` bytes of an octet string, bare or as a `DER` `OCTET STRING`.
fn octets<const N: usize>(value: &[u8], extension: AttestationExtension) -> Result<[u8; N], Error> {
    let content = match value {
        [OCTET_STRING, length, content @ ..] if content.len() == N && usize::from(*length) == N => {
            content
        }
        bare => bare,
    };
    content.try_into().map_err(|_| bad(extension))
}

/// Read the cardholder name: a `DER` `UTF8String`, its length in the fewest octets (`X.690` §10.1).
/// It can be overwritten with `PW3`.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_cardholder_name(value: &[u8]) -> Result<&str, Error> {
    let error = bad(AttestationExtension::CardholderName);
    let mut rest = value;
    match ber::next(&mut rest) {
        Ok((UTF8_STRING, name)) if rest.is_empty() && is_shortest(value.len(), name.len()) => {
            std::str::from_utf8(name).map_err(|_| error)
        }
        _ => Err(error),
    }
}

/// Whether an entry of `entry` bytes writes the length of its `content` bytes in the shortest form.
const fn is_shortest(entry: usize, content: usize) -> bool {
    let header = match content {
        0..=0x7f => 2,
        0x80..=0xff => 3,
        _ => 4,
    };
    entry - content == header
}

/// Read where the attested key came from: a `DER` `INTEGER`, 0 or 1.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_key_source(value: &[u8]) -> Result<KeySource, Error> {
    x509::integer(value)
        .and_then(|number| u8::try_from(number).ok())
        .and_then(KeySource::from_code)
        .ok_or(bad(AttestationExtension::KeySource))
}

/// Read the firmware version: major, minor, build.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there are not three bytes.
pub fn parse_version(value: &[u8]) -> Result<[u8; 3], Error> {
    octets(value, AttestationExtension::Version)
}

/// Read the fingerprint of the attested key. It can be overwritten with `PW3`: the page says to
/// verify the public key and compute the fingerprint again.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there are not
/// [`FINGERPRINT_LENGTH`] bytes.
pub fn parse_fingerprint(value: &[u8]) -> Result<[u8; FINGERPRINT_LENGTH], Error> {
    octets(value, AttestationExtension::Fingerprint)
}

/// Read the four bytes of the generation date, as they are. The attestation page gives no epoch or
/// byte order for them, so they are not turned into a time. It can be overwritten with `PW3`.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there are not four bytes.
pub fn parse_generation_date(value: &[u8]) -> Result<[u8; 4], Error> {
    octets(value, AttestationExtension::GenerationDate)
}

/// Read the signature counter: a `DER` `INTEGER`. The page gives no range; one that is negative or
/// over 32 bits is refused.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_signature_counter(value: &[u8]) -> Result<u32, Error> {
    x509::integer(value).ok_or(bad(AttestationExtension::SignatureCounter))
}

/// Read the serial number of the device: a `DER` `INTEGER`. The page gives no range; one that is
/// negative or over 32 bits is refused.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_serial_number(value: &[u8]) -> Result<u32, Error> {
    x509::integer(value).ok_or(bad(AttestationExtension::SerialNumber))
}

/// Read the user interaction flag of the attested key: one byte.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, when there is not one listed byte.
pub fn parse_touch_policy(value: &[u8]) -> Result<TouchPolicy, Error> {
    let [byte] = octets(value, AttestationExtension::TouchPolicy)?;
    TouchPolicy::from_code(byte).ok_or(bad(AttestationExtension::TouchPolicy))
}

/// Read the form-factor byte. The page lists `00` to `05`; `None` is its `00`, "unspecified". The
/// bytes the `PIV` page lists for `FIPS` devices are not on this page and are refused.
///
/// # Errors
///
/// [`Error::BadValue`], carrying the extension's last arc, for anything else.
pub fn parse_form_factor(value: &[u8]) -> Result<Option<(FormFactor, Line)>, Error> {
    let error = bad(AttestationExtension::FormFactor);
    match octets(value, AttestationExtension::FormFactor)? {
        [0x00] => Ok(None),
        [byte @ 0x01..=0x05] => management::form_factor(byte).map(Some).ok_or(error),
        _ => Err(error),
    }
}
