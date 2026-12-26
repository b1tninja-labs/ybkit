//! Tag, length, value with the longer length forms, which `crate::tlv` refuses.
//!
//! An `RSA` factor or a public key is longer than 127 bytes. `yubico:piv-metadata` gives the forms
//! for `GET METADATA`: one byte up to 127, then `81 xx` or `82 xx xx` (also `BER-TLV`,
//! `nist:sp800-166§9.1`, `X.690` §8.1.3). Authentication is `PIV`'s `GENERAL AUTHENTICATE`, whose
//! examples use `82 xx xx` inside the `7C` template (`nist:sp800-73pt2-5§A.3`). That the data of an
//! import, Yubico's own command, uses these forms is an inference; no page read says so.

use crate::Error;

pub(super) fn push(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), Error> {
    let length = u16::try_from(value.len()).map_err(|_| Error::UnsupportedLength(value.len()))?;
    out.push(tag);
    match length.to_be_bytes() {
        [0, low @ 0..=0x7f] => out.push(low),
        [0, low] => out.extend_from_slice(&[0x81, low]),
        [high, low] => out.extend_from_slice(&[0x82, high, low]),
    }
    out.extend_from_slice(value);
    Ok(())
}

/// Take one entry off the front of `data`.
pub(super) fn next<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8]), Error> {
    let [tag, first, rest @ ..] = *data else {
        return Err(Error::Truncated);
    };
    let (length, rest) = match (*first, rest) {
        (short @ 0..=0x7f, rest) => (usize::from(short), rest),
        (0x81, [low, rest @ ..]) => (usize::from(*low), rest),
        (0x82, [high, low, rest @ ..]) => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        (0x81 | 0x82, _) => return Err(Error::Truncated),
        (other, _) => return Err(Error::UnsupportedLength(usize::from(other))),
    };
    let value = rest.get(..length).ok_or(Error::Truncated)?;
    *data = &rest[length..];
    Ok((*tag, value))
}
