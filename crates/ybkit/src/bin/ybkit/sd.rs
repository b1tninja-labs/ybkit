//! `sd info`: what the Security Domain holds about its keys and the card. `SELECT` and `GET DATA`
//! only; the bytes are built by `ybkit::securitydomain`.

use std::fmt::Write as _;

use ybkit::securitydomain::{self, KeyInformation};

use crate::admin::{Host, apdu, select};
use crate::info::fetch;

/// `GET RESPONSE`, as `info` sends it.
const MORE: [u8; 4] = [0x00, 0xc0, 0x00, 0x00];

const OBJECTS: [(&str, u16); 5] = [
    ("key information", securitydomain::KEY_INFORMATION),
    (
        "card recognition data",
        securitydomain::CARD_RECOGNITION_DATA,
    ),
    ("CPLC", securitydomain::CPLC),
    ("KLOC CA identifiers", securitydomain::CA_KLOC_IDENTIFIERS),
    ("KLCC CA identifiers", securitydomain::CA_KLCC_IDENTIFIERS),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// `yubico:yubikit-scp` (`ScpKid`).
fn protocol(id: u8) -> &'static str {
    match id {
        0x01 => " (SCP03)",
        0x11 => " (SCP11a)",
        0x13 => " (SCP11b)",
        0x15 => " (SCP11c)",
        _ => "",
    }
}

fn key_line(key: &KeyInformation) -> String {
    let components: Vec<String> = key
        .components
        .iter()
        .map(|&(kind, length)| {
            // `yubico:yubikit-securitydomain` (`KeyType`).
            let name = match kind {
                0x88 => " (AES)",
                0xb0 => " (ECC public)",
                0xb1 => " (ECC private)",
                0xf0 => " (ECC parameters)",
                _ => "",
            };
            format!("type {kind:02x}{name} length {length:02x}")
        })
        .collect();
    let factory = if key.version == 0xff {
        " (the factory SCP03 version)"
    } else {
        ""
    };
    format!(
        "  key id {:02x}{}, version {:02x}{factory}: {}",
        key.id,
        protocol(key.id),
        key.version,
        components.join(", ")
    )
}

/// `ybkit sd info --reader <name>`. An object the card does not give is reported with its status
/// word, and the next is still asked for.
pub fn info(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let open = apdu(
        &ybkit::Command {
            cla: 0x00,
            ins: 0xa4,
            p1: 0x04,
            p2: 0x00,
            data: securitydomain::AID.to_vec(),
        },
        false,
    )?;
    let requests = OBJECTS
        .iter()
        .map(|&(name, tag)| Ok((name, apdu(&securitydomain::get_data(tag), true)?)))
        .collect::<Result<Vec<_>, String>>()?;
    host.with_card(reader, &mut |card| {
        select(card, &open, "Security Domain")?;
        let mut lines = vec!["Security Domain".to_owned()];
        for (name, request) in &requests {
            let (data, status) = fetch(card, request, &MORE, name)?;
            if status != 0x9000 {
                lines.push(format!("{name}: the card answered {status:04X}"));
                continue;
            }
            let keys = (*name == OBJECTS[0].0)
                .then(|| securitydomain::key_information(&data))
                .flatten();
            match keys {
                Some(keys) => {
                    lines.push(format!("{name}:"));
                    lines.extend(keys.iter().map(key_line));
                }
                None => lines.push(format!("{name}: {}", hex(&data))),
            }
        }
        Ok(lines.join("\n"))
    })
}
