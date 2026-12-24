//! Tag, one length byte, value: the shape both the management and `OATH` interfaces use.

use crate::Error;

const LONGEST: usize = 0x7f;

pub(crate) fn push(out: &mut Vec<u8>, tag: u8, parts: &[&[u8]]) -> Result<(), Error> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let byte = u8::try_from(length)
        .ok()
        .filter(|_| length <= LONGEST)
        .ok_or(Error::UnsupportedLength(length))?;
    out.push(tag);
    out.push(byte);
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(())
}

/// Take one entry off the front of `data`, where the length byte is the whole length, 0 to 255.
pub(crate) fn next_full<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8]), Error> {
    let [tag, length, rest @ ..] = *data else {
        return Err(Error::Truncated);
    };
    let length = usize::from(*length);
    let value = rest.get(..length).ok_or(Error::Truncated)?;
    *data = &rest[length..];
    Ok((*tag, value))
}

/// Take one entry off the front of `data`, refusing the lengths of 128 and up: `OATH` pages do not
/// say how those would be written.
pub(crate) fn next<'a>(data: &mut &'a [u8]) -> Result<(u8, &'a [u8]), Error> {
    if let Some(&length) = data.get(1) {
        if usize::from(length) > LONGEST {
            return Err(Error::UnsupportedLength(usize::from(length)));
        }
    }
    next_full(data)
}

/// Take one entry off the front of `data` and require its tag.
pub(crate) fn expect<'a>(data: &mut &'a [u8], expected: u8) -> Result<&'a [u8], Error> {
    let (found, value) = next(data)?;
    if found == expected {
        Ok(value)
    } else {
        Err(Error::UnexpectedTag { expected, found })
    }
}
