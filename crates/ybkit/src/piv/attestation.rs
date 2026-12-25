//! The values of the extensions Yubico puts in a `PIV` attestation certificate
//! (`yubico:piv-attestation§Implementation`).
//!
//! The certificate is `DER` `X.509`, and finding an extension in it is the caller's business. Each
//! function takes the content of the extension's `extnValue` octet string. The page does not say
//! whether that wraps a further `DER` type. The example certificate of `yubico:piv-attest` shows
//! the firmware version, policy and form factor bare, and the serial number as a `DER` `INTEGER`;
//! that one example is all that says so.

use super::{PinPolicy, TouchPolicy};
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
