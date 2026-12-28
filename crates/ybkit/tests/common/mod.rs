//! Invented certificate shapes, for the tests of the two attestation modules.

/// One `DER` entry, lengths up to 65535.
pub fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut out = vec![tag];
    match u16::try_from(content.len()).unwrap().to_be_bytes() {
        [0, low @ 0..=0x7f] => out.push(low),
        [0, low] => out.extend_from_slice(&[0x81, low]),
        [high, low] => out.extend_from_slice(&[0x82, high, low]),
    }
    out.extend(content);
    out
}

/// An extension `1.3.6.1.4.1.41482.` then `last`.
pub fn extension(last: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid = [&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xc4, 0x0a][..], last].concat();
    let flag = if critical {
        der(0x01, &[&[0xff]])
    } else {
        Vec::new()
    };
    der(0x30, &[&der(0x06, &[&oid]), &flag, &der(0x04, &[value])])
}

/// Only the shape of a certificate: invented fields, long enough to need the long length forms.
pub fn certificate(extensions: &[Vec<u8>]) -> Vec<u8> {
    let version = der(0xa0, &[&der(0x02, &[&[2]])]);
    let serial = der(0x02, &[&[1]]);
    let filler = der(0x30, &[&[0; 200]]);
    let list = if extensions.is_empty() {
        Vec::new()
    } else {
        der(0xa3, &[&der(0x30, &[&extensions.concat()])])
    };
    let tbs = der(0x30, &[&version, &serial, &filler, &list]);
    der(0x30, &[&tbs, &der(0x30, &[]), &der(0x03, &[&[0; 300]])])
}
