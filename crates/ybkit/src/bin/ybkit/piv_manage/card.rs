//! What every `PIV` management command does with the card: send (with chaining and
//! `GET RESPONSE`), read the version and metadata, authenticate the management key and verify the
//! `PIN`. Nothing is sent twice.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use des::TdesEde3;
use ybkit::Command;
use ybkit::piv::auth::{self, ManagementKeyAlgorithm};
use ybkit::piv::response::{Metadata, parse_metadata, parse_version};
use ybkit::piv::{self, PIN_FIELD_LENGTH, TouchPolicy, command};
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, apdu, ask, exchange, select};
use crate::pcsc::Transmit;

/// `INS` of `VERIFY` (`yubico:piv-verify`).
const VERIFY_INS: u8 = 0x20;
/// The class bit of every part of a chained command but the last
/// (`nist:sp800-73pt2-5§3.3.1`, `§A.3`).
const CHAINED: u8 = 0x10;
/// The most data one part carries.
const PART: usize = 255;
/// How many continuations to follow before giving up.
const PARTS: usize = 64;
/// `GET RESPONSE` as the examples of `yubico:piv-metadata` send it.
const MORE: [u8; 4] = [0x00, 0xc0, 0x00, 0x00];
/// The first firmware with `GET METADATA` (`yubico:piv-extensions§GET METADATA`).
pub const METADATA_SINCE: [u8; 3] = [5, 3, 0];
/// The factory management key (`yubico:piv-commands`, "Set management key"). It is published.
const DEFAULT_MANAGEMENT_KEY: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];

/// The bytes of a management key.
pub type Key = Zeroizing<Vec<u8>>;
/// The field a `PIN` travels in.
pub type Pin = Zeroizing<[u8; PIN_FIELD_LENGTH]>;

/// The bytes of a management key typed as hexadecimal; `None` unless it is 16, 24 or 32 bytes.
pub fn hex_key(typed: &str) -> Option<Key> {
    let digits = typed.as_bytes();
    if ![32, 48, 64].contains(&digits.len()) {
        return None;
    }
    let mut key = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.chunks_exact(2) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        key.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(key)
}

/// Ask for the current management key. The word `default` means the factory one.
pub fn ask_management_key(host: &mut impl Host) -> Result<Key, String> {
    let typed = ask(
        host,
        "Current management key (hexadecimal, or the word default)",
    )?;
    if typed.as_str() == "default" {
        return Ok(Zeroizing::new(DEFAULT_MANAGEMENT_KEY.to_vec()));
    }
    hex_key(&typed).ok_or_else(|| {
        "a management key is 32, 48 or 64 hexadecimal digits; nothing was sent".to_owned()
    })
}

/// Ask for the `PIN`.
pub fn ask_pin(host: &mut impl Host) -> Result<Pin, String> {
    let typed = ask(host, "PIN")?;
    piv::pin_field(typed.as_bytes())
        .map(Zeroizing::new)
        .ok_or_else(|| {
            "a PIV PIN is 6 to 8 printable ASCII characters; nothing was sent".to_owned()
        })
}

/// The name a management-key algorithm goes by on the command line.
pub const fn algorithm_name(algorithm: ManagementKeyAlgorithm) -> &'static str {
    match algorithm {
        ManagementKeyAlgorithm::TripleDes => "tdes",
        ManagementKeyAlgorithm::Aes128 => "aes128",
        ManagementKeyAlgorithm::Aes192 => "aes192",
        ManagementKeyAlgorithm::Aes256 => "aes256",
    }
}

/// The bytes in a key of `algorithm` (`yubico:piv-commands`, "Set management key").
pub const fn key_length(algorithm: ManagementKeyAlgorithm) -> usize {
    match algorithm {
        ManagementKeyAlgorithm::Aes128 => 16,
        ManagementKeyAlgorithm::TripleDes | ManagementKeyAlgorithm::Aes192 => 24,
        ManagementKeyAlgorithm::Aes256 => 32,
    }
}

/// One block of the cipher in `ECB` mode, which is what a challenge is answered with
/// (`nist:sp800-73pt2-5§A.1`, `nist:sp800-78-5§6.2`).
pub fn encrypt_block(
    algorithm: ManagementKeyAlgorithm,
    key: &[u8],
    block: &[u8],
) -> Result<Vec<u8>, String> {
    fn one<C: KeyInit + BlockEncrypt>(key: &[u8], block: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = C::new_from_slice(key).map_err(|_| "a management key of the wrong length")?;
        if block.len() != C::block_size() {
            return Err("the challenge is not one block of the cipher".to_owned());
        }
        let mut out = aes::cipher::Block::<C>::clone_from_slice(block);
        cipher.encrypt_block(&mut out);
        Ok(out.to_vec())
    }
    match algorithm {
        ManagementKeyAlgorithm::TripleDes => one::<TdesEde3>(key, block),
        ManagementKeyAlgorithm::Aes128 => one::<Aes128>(key, block),
        ManagementKeyAlgorithm::Aes192 => one::<Aes192>(key, block),
        ManagementKeyAlgorithm::Aes256 => one::<Aes256>(key, block),
    }
}

/// Send one command and, while the answer is `61xx`, `GET RESPONSE`.
pub fn fetch(card: &mut dyn Transmit, bytes: &[u8], what: &str) -> Result<(Vec<u8>, u16), String> {
    let (mut data, mut status) = exchange(card, bytes, what)?;
    for _ in 0..PARTS {
        if status >> 8 != 0x61 {
            return Ok((data, status));
        }
        let (part, next) = exchange(card, &MORE, what)?;
        data.extend(part);
        status = next;
    }
    Err(format!("{what}: the answer does not end"))
}

/// The parts of a command whose data may be longer than one short `APDU` takes. Each part holds
/// what the command holds, so each is wiped when dropped. `le` asks for an answer, on the last.
pub fn parts(request: &Command, le: bool) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
    let chunks: Vec<&[u8]> = if request.data.is_empty() {
        vec![&[]]
    } else {
        request.data.chunks(PART).collect()
    };
    let last = chunks.len() - 1;
    chunks
        .iter()
        .enumerate()
        .map(|(at, &chunk)| {
            let mut part = Command {
                cla: request.cla | if at < last { CHAINED } else { 0 },
                ins: request.ins,
                p1: request.p1,
                p2: request.p2,
                data: chunk.to_vec(),
            };
            let bytes = apdu(&part, le && at == last).map(Zeroizing::new);
            part.data.zeroize();
            bytes
        })
        .collect()
}

/// Send a command, chained if need be. It stops at the first part the card does not take.
pub fn send(
    card: &mut dyn Transmit,
    parts: &[Zeroizing<Vec<u8>>],
    what: &str,
) -> Result<(Vec<u8>, u16), String> {
    let (last, first) = parts.split_last().ok_or("a command with no bytes")?;
    for part in first {
        match exchange(card, part, what)?.1 {
            0x9000 => {}
            status => return Ok((Vec::new(), status)),
        }
    }
    fetch(card, last, what)
}

/// What a status word other than success means after a command that changes something.
pub fn refused(what: &str, status: u16) -> String {
    let meaning = match status {
        0x6982 => ": security status not satisfied",
        0x6a80 => ": the card refused the data",
        0x6a81 => ": function not supported",
        0x6a84 => ": not enough memory",
        0x6a86 => ": the card refused the slot or the algorithm",
        _ => "",
    };
    format!("{what}: the card answered {status:04X}{meaning}; it is not sent again")
}

/// Send a command that must end in success.
pub fn change(card: &mut dyn Transmit, request: &Command, what: &str) -> Result<(), String> {
    match send(card, &parts(request, false)?, what)?.1 {
        0x9000 => Ok(()),
        status => Err(refused(what, status)),
    }
}

/// `SELECT` and `GET VERSION`: the firmware version.
pub fn open(card: &mut dyn Transmit) -> Result<[u8; 3], String> {
    select(card, &apdu(&command::select(), true)?, "PIV")?;
    let (data, status) = fetch(card, &apdu(&command::get_version(), false)?, "GET VERSION")?;
    if status != 0x9000 {
        return Err(format!("GET VERSION: the card answered {status:04X}"));
    }
    parse_version(&data).map_err(|error| format!("GET VERSION: {error}"))
}

/// Refuse a command the firmware does not have, before anything else is sent.
pub fn require(version: [u8; 3], least: [u8; 3], what: &str) -> Result<(), String> {
    if version >= least {
        return Ok(());
    }
    let dotted = |v: [u8; 3]| format!("{}.{}.{}", v[0], v[1], v[2]);
    Err(format!(
        "{what} needs firmware {} or later, and this is {}; nothing was changed",
        dotted(least),
        dotted(version)
    ))
}

/// `GET METADATA` of a key reference. `Err` carries the status word of any other answer.
pub fn metadata(card: &mut dyn Transmit, reference: u8) -> Result<Result<Metadata, u16>, String> {
    let request = apdu(&command::get_metadata(reference), false)?;
    let (data, status) = fetch(card, &request, "GET METADATA")?;
    if status != 0x9000 {
        return Ok(Err(status));
    }
    parse_metadata(&data)
        .map(Ok)
        .map_err(|error| format!("GET METADATA: {error}"))
}

/// The algorithm of the management key, and whether using it needs a touch. Before 5.3 there is
/// no `GET METADATA`, and no `AES` either (5.4.2), so it is `Triple-DES` and the touch requirement
/// is not known. The metadata of `9B` holds the policy (`yubico:piv-commands`, Table 2).
pub fn management_key(
    card: &mut dyn Transmit,
    version: [u8; 3],
) -> Result<(ManagementKeyAlgorithm, Option<bool>), String> {
    if version < METADATA_SINCE {
        return Ok((ManagementKeyAlgorithm::TripleDes, None));
    }
    let found = metadata(card, piv::SLOT_MANAGEMENT_KEY)?.map_err(|status| {
        format!(
            "GET METADATA of the management key: the card answered {status:04X}; no key was used"
        )
    })?;
    let touch = found
        .policy
        .map(|(_, touch)| matches!(touch, TouchPolicy::Always | TouchPolicy::Cached));
    found
        .algorithm
        .and_then(|algorithm| ManagementKeyAlgorithm::from_code(algorithm.code()))
        .map(|algorithm| (algorithm, touch))
        .ok_or_else(|| "the card names no management key algorithm known here".to_owned())
}

/// Single authentication of the management key: the card's challenge, encrypted
/// (`yubico:piv-auth-mgmt`, `nist:sp800-73pt2-5§A.1`). Once; a wrong key is not tried again.
pub fn authenticate(
    card: &mut dyn Transmit,
    algorithm: ManagementKeyAlgorithm,
    key: &[u8],
) -> Result<(), String> {
    if key.len() != key_length(algorithm) {
        return Err(format!(
            "the card's management key is {}, {} bytes, and {} were typed; the key was not used",
            algorithm_name(algorithm),
            key_length(algorithm),
            key.len()
        ));
    }
    let request = apdu(&auth::request_challenge(algorithm), false)?;
    let (data, status) = fetch(card, &request, "management key challenge")?;
    if status != 0x9000 {
        return Err(format!(
            "management key challenge: the card answered {status:04X}; the key was not used"
        ));
    }
    let challenge = auth::parse_challenge(&data)
        .map_err(|error| format!("management key challenge: {error}"))?;
    let response = encrypt_block(algorithm, key, challenge)?;
    let answer = auth::answer_challenge(algorithm, &response)
        .map_err(|error| format!("management key: {error}"))?;
    match fetch(card, &apdu(&answer, false)?, "management key")?.1 {
        0x9000 => Ok(()),
        auth::AUTHENTICATE_FAILED => Err(
            "the management key was wrong (6982). Nothing was changed; it is not tried again. No \
             page read gives this key a try counter"
                .to_owned(),
        ),
        status => Err(refused("management key", status)),
    }
}

/// Read the algorithm the card's management key has, then authenticate with `key`.
pub fn unlock(card: &mut dyn Transmit, version: [u8; 3], key: &[u8]) -> Result<(), String> {
    let (algorithm, _) = management_key(card, version)?;
    authenticate(card, algorithm, key)
}

/// `VERIFY` the `PIN`, once. Where the card reports that no try is left, nothing is sent. A wrong
/// `PIN` is answered with the tries left.
pub fn verify_pin(card: &mut dyn Transmit, version: [u8; 3], pin: &Pin) -> Result<(), String> {
    if version >= METADATA_SINCE {
        let retries = metadata(card, piv::SLOT_PIN)?.map(|found| found.retries);
        if retries.is_ok_and(|retries| retries.is_some_and(|r| r.remaining == 0)) {
            return Err("the PIN is blocked (tries left: 0); no PIN was sent".to_owned());
        }
    }
    let request = Command {
        cla: 0x00,
        ins: VERIFY_INS,
        p1: 0x00,
        p2: piv::SLOT_PIN,
        data: pin.to_vec(),
    };
    let parts = parts(&request, false)?;
    let mut data = request.data;
    data.zeroize();
    match send(card, &parts, "verify PIN")?.1 {
        0x9000 => Ok(()),
        status @ 0x63c0..=0x63cf => {
            let tries = status & 0x0f;
            let more = if tries == 15 { " or more" } else { "" };
            Err(format!(
                "the PIN was wrong. PIN tries left: {tries}{more}. It is not sent again"
            ))
        }
        0x6983 => Err("the PIN is blocked. PIN tries left: 0".to_owned()),
        status => Err(refused("verify PIN", status)),
    }
}
