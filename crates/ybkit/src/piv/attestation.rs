//! The values of the extensions Yubico puts in a `PIV` attestation certificate
//! (`yubico:piv-attestation§Implementation`).
//!
//! The certificate is `DER` `X.509`; [`find_extension`] locates one of these extensions in it. Each
//! value function takes the content of the extension's `extnValue` octet string. The page does not say
//! whether that wraps a further `DER` type. The example certificate of `yubico:piv-attest` shows
//! the firmware version, policy and form factor bare, and the serial number as a `DER` `INTEGER`;
//! that one example is all that says so.

use super::{PinPolicy, TouchPolicy};
use crate::codes::codes;
use crate::management::{self, FormFactor, Line};
use crate::{Error, x509};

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
    x509::integer(value).ok_or(bad(AttestationExtension::SerialNumber))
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
