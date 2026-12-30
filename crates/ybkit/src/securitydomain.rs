//! Reading the Security Domain, which holds the secure channel keys. Only `GET DATA` is built:
//! nothing here can write or reset.
//!
//! The applet identifier and the `CPLC` tag are `yubico:scp-specifics`; the other tags are the
//! constants of `yubico:yubikit-securitydomain`; `GET DATA` is `globalplatform:gp-card-2.3.1§11.3`
//! and the key information template its §11.3.3.1.1.

use crate::Command;

/// The applet identifier of the Issuer Security Domain.
pub const AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00];
/// `INS` of `GET DATA`.
pub const GET_DATA_INS: u8 = 0xca;

/// The key information template.
pub const KEY_INFORMATION: u16 = 0x00e0;
/// Card recognition data, in the card data object.
pub const CARD_RECOGNITION_DATA: u16 = 0x0066;
/// Card production life cycle data.
pub const CPLC: u16 = 0x9f7f;
/// Subject key identifiers of the `KLOC` certificate authorities.
pub const CA_KLOC_IDENTIFIERS: u16 = 0xff33;
/// The same for `KLCC`.
pub const CA_KLCC_IDENTIFIERS: u16 = 0xff34;

/// The tag of one key's entry in the template.
const KEY_ENTRY: u8 = 0xc0;

/// `00 CA` with the tag in `P1` `P2`. Send it with a zero `Le`.
#[must_use]
pub fn get_data(tag: u16) -> Command {
    let [p1, p2] = tag.to_be_bytes();
    Command {
        cla: 0x00,
        ins: GET_DATA_INS,
        p1,
        p2,
        data: Vec::new(),
    }
}

/// One key of the Security Domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInformation {
    /// Key identifier.
    pub id: u8,
    /// Key version number.
    pub version: u8,
    /// Type and length of each component.
    pub components: Vec<(u8, u8)>,
}

/// The value of one entry with `tag` and a one-byte length, and what follows it.
fn entry(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    match data {
        [found, length, rest @ ..] if *found == tag && *length < 0x80 => {
            rest.split_at_checked(usize::from(*length))
        }
        _ => None,
    }
}

/// The keys of a key information answer, with or without the `E0` around them. `None` for anything
/// else, the extended structure (key type `FF`) included.
#[must_use]
pub fn key_information(answer: &[u8]) -> Option<Vec<KeyInformation>> {
    let mut data = match entry(answer, 0xe0) {
        Some((inside, [])) => inside,
        _ => answer,
    };
    let mut keys = Vec::new();
    while !data.is_empty() {
        let (value, rest) = entry(data, KEY_ENTRY)?;
        data = rest;
        let [id, version, components @ ..] = value else {
            return None;
        };
        if components.is_empty() || components.len() % 2 != 0 {
            return None;
        }
        let components: Vec<(u8, u8)> = components.chunks(2).map(|c| (c[0], c[1])).collect();
        if components.iter().any(|&(kind, _)| kind == 0xff) {
            return None;
        }
        keys.push(KeyInformation {
            id: *id,
            version: *version,
            components,
        });
    }
    Some(keys)
}
