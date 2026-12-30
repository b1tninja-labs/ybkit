//! The reads over `CCID`: device information, `PIV`, `OATH` and `OTP`. None sends a `PIN`, a
//! management key or anything that writes.

use std::fmt::Write as _;
use std::num::NonZeroU64;

use ybkit::management::read::DeviceInfo;
use ybkit::oath::command::Form;
use ybkit::oath::response::{Listed, Outcome};
use ybkit::oath::{Kind, response};
use ybkit::otp::status::{Status, read_device_info, read_status};
use ybkit::piv::{self, command, response as piv_response};
use ybkit::{oath, otp};

use crate::admin::{Host, apdu, exchange, select};
use crate::pcsc::Transmit;
use crate::report;

/// How many continuations to follow before giving up.
const PARTS: usize = 64;
/// The period of a `TOTP` credential whose name gives none (`RFC 6238` §5.2).
const DEFAULT_PERIOD: u64 = 30;
/// `GET RESPONSE` as the examples of `yubico:piv-metadata` send it.
const PIV_MORE: [u8; 4] = [0x00, 0xc0, 0x00, 0x00];

/// Send one command and, while the answer is `61xx`, `more`.
fn fetch(
    card: &mut dyn Transmit,
    command: &[u8],
    more: &[u8],
    what: &str,
) -> Result<(Vec<u8>, u16), String> {
    let (mut data, mut status) = exchange(card, command, what)?;
    for _ in 0..PARTS {
        if status >> 8 != 0x61 {
            return Ok((data, status));
        }
        let (part, next) = exchange(card, more, what)?;
        data.extend(part);
        status = next;
    }
    Err(format!("{what}: the answer does not end"))
}

/// The data of an answer that must be a success.
fn expect(
    card: &mut dyn Transmit,
    command: &[u8],
    more: &[u8],
    what: &str,
) -> Result<Vec<u8>, String> {
    match fetch(card, command, more, what)? {
        (data, 0x9000) => Ok(data),
        (_, status) => Err(format!("{what}: the card answered {status:04X}")),
    }
}

/// The `AID` of the `OTP` applet, selected as the examples of `yubico:otp-read-status` do.
fn select_otp() -> Result<Vec<u8>, String> {
    apdu(
        &ybkit::Command {
            cla: 0x00,
            ins: 0xa4,
            p1: 0x04,
            p2: 0x00,
            data: otp::AID.to_vec(),
        },
        false,
    )
}

/// The device information, read through the `OTP` applet (`yubico:get-device-info`).
pub fn device(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let open = select_otp()?;
    let request = apdu(&read_device_info(), false)?;
    host.with_card(reader, &mut |card| {
        select(card, &open, "OTP")?;
        match exchange(card, &request, "read device information")? {
            (data, 0x9000) => DeviceInfo::parse(&data)
                .map(|info| report::render(&info).trim_end().to_owned())
                .map_err(|error| format!("cannot read the answer: {error}")),
            (_, status) => Err(format!(
                "read device information: the card answered {status:04X}"
            )),
        }
    })
}

/// The `OTP` slots (`yubico:otp-read-status`).
pub fn otp(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let open = select_otp()?;
    let request = apdu(&read_status(), false)?;
    host.with_card(reader, &mut |card| {
        select(card, &open, "OTP")?;
        let (data, word) = exchange(card, &request, "read OTP status")?;
        if word != 0x9000 {
            return Err(format!("read OTP status: the card answered {word:04X}"));
        }
        let status = Status::parse(&data).ok_or("read OTP status: the answer is not six bytes")?;
        Ok(describe_slots(status))
    })
}

fn describe_slots(status: Status) -> String {
    let Status {
        major,
        minor,
        patch,
        sequence,
        touch_level,
    } = status;
    // That the bits are in the first byte is read from the manual's example; `ykdef` gives the
    // bits and no byte order.
    let bits = touch_level[0];
    let mut text = format!("firmware: {major}.{minor}.{patch}\n");
    for (slot, valid, touch) in [
        (
            1,
            otp::StatusBit::Config1Valid,
            otp::StatusBit::Config1Touch,
        ),
        (
            2,
            otp::StatusBit::Config2Valid,
            otp::StatusBit::Config2Touch,
        ),
    ] {
        let state = match (bits & valid.code() != 0, bits & touch.code() != 0) {
            (false, _) => "empty",
            (true, false) => "programmed",
            (true, true) => "programmed, needs a touch",
        };
        let _ = writeln!(text, "slot {slot}: {state}");
    }
    let _ = write!(
        text,
        "sequence number: {sequence}\ntouch level bytes: {:02x} {:02x}",
        touch_level[0], touch_level[1]
    );
    text
}

/// `yubico:piv-metadata`'s Table 2.
fn slot_name(slot: u8) -> &'static str {
    match slot {
        0x9a => "authentication",
        0x9c => "signing",
        0x9d => "key management",
        0x9e => "card authentication",
        piv::SLOT_ATTESTATION => "attestation",
        _ => "retired",
    }
}

/// `GET VERSION`, `GET SERIAL` and `GET METADATA` (`yubico:piv-extensions`). No `VERIFY`, not even
/// an empty one, and no management key.
pub fn piv(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let open = apdu(&command::select(), true)?;
    let version = apdu(&command::get_version(), false)?;
    let serial = apdu(&command::get_serial(), false)?;
    host.with_card(reader, &mut |card| {
        select(card, &open, "PIV")?;
        let data = expect(card, &version, &PIV_MORE, "GET VERSION")?;
        let version =
            piv_response::parse_version(&data).map_err(|error| format!("GET VERSION: {error}"))?;
        let [major, minor, patch] = version;
        let mut text = format!("PIV version: {major}.{minor}.{patch}\n");
        match fetch(card, &serial, &PIV_MORE, "GET SERIAL")? {
            (data, 0x9000) => {
                let number = piv_response::parse_serial(&data)
                    .map_err(|error| format!("GET SERIAL: {error}"))?;
                let _ = writeln!(text, "serial: {number}");
            }
            (_, status) => {
                let _ = writeln!(
                    text,
                    "serial: not reported (the card answered {status:04X})"
                );
            }
        }
        // `yubico:piv-extensions§GET METADATA`: firmware 5.3.
        if version < [5, 3, 0] {
            text.push_str(
                "PIN, PUK, management key and slots: not readable before 5.3 without a PIN try",
            );
            return Ok(text);
        }
        for (name, reference) in [("PIN", piv::SLOT_PIN), ("PUK", piv::SLOT_PUK)] {
            let _ = writeln!(text, "{name}: {}", metadata(card, reference)?.0);
        }
        let _ = writeln!(
            text,
            "management key: {}",
            metadata(card, piv::SLOT_MANAGEMENT_KEY)?.0
        );
        // A slot without a key: the pages give no status word, so each is shown.
        let mut empty: Vec<(u16, Vec<String>)> = Vec::new();
        let slots = [0x9a, 0x9c, 0x9d, 0x9e]
            .into_iter()
            .chain(0x82..=0x95)
            .chain([piv::SLOT_ATTESTATION]);
        for slot in slots {
            match metadata(card, slot)? {
                (line, 0x9000) => {
                    let _ = writeln!(text, "slot {slot:02x} ({}): {line}", slot_name(slot));
                }
                (_, status) => match empty.iter_mut().find(|(word, _)| *word == status) {
                    Some((_, list)) => list.push(format!("{slot:02x}")),
                    None => empty.push((status, vec![format!("{slot:02x}")])),
                },
            }
        }
        for (status, list) in empty {
            let _ = writeln!(
                text,
                "no key reported (the card answered {status:04X}): {}",
                list.join(" ")
            );
        }
        Ok(text.trim_end().to_owned())
    })
}

/// One `GET METADATA`, as a line, with the status word.
fn metadata(card: &mut dyn Transmit, reference: u8) -> Result<(String, u16), String> {
    let request = apdu(&command::get_metadata(reference), false)?;
    let (data, status) = fetch(card, &request, &PIV_MORE, "GET METADATA")?;
    if status != 0x9000 {
        return Ok((
            format!("not reported (the card answered {status:04X})"),
            status,
        ));
    }
    let line = match piv_response::parse_metadata(&data) {
        Ok(metadata) => describe_metadata(&metadata),
        Err(error) => format!("present; its metadata is not understood: {error}"),
    };
    Ok((line, status))
}

fn describe_metadata(metadata: &piv_response::Metadata) -> String {
    let mut parts = Vec::new();
    if let Some(algorithm) = metadata.algorithm {
        if algorithm != piv::KeyAlgorithm::PinOrPuk {
            parts.push(format!("{algorithm:?}"));
        }
    }
    if let Some(retries) = metadata.retries {
        parts.push(format!(
            "tries left {} of {}",
            retries.remaining, retries.total
        ));
    }
    if let Some((pin, touch)) = metadata.policy {
        parts.push(format!("PIN policy {pin:?}, touch policy {touch:?}"));
    }
    if let Some(origin) = metadata.origin {
        parts.push(format!("{origin:?}"));
    }
    if let Some(default) = metadata.default_value {
        let value = if default {
            "default"
        } else {
            "not the default"
        };
        parts.push(format!("value is {value}"));
    }
    parts.join("; ")
}

/// Select the `OATH` applet and read what it says of itself (`ykoath§SELECT INSTRUCTION`).
fn select_oath(card: &mut dyn Transmit) -> Result<response::Selected, String> {
    let open = apdu(&oath::command::select(), false)?;
    match exchange(card, &open, "SELECT OATH")? {
        (data, 0x9000) => {
            response::parse_select(&data).map_err(|error| format!("SELECT OATH: {error}"))
        }
        (_, status) => Err(format!(
            "SELECT OATH: the card answered {status:04X}; nothing else was sent"
        )),
    }
}

/// A challenge in the answer to `SELECT` says a password is set.
fn open_oath(card: &mut dyn Transmit) -> Result<(), String> {
    if select_oath(card)?.challenge.is_some() {
        return Err(
            "the OATH application has a password, which ybkit does not support; nothing else was \
             sent"
                .to_owned(),
        );
    }
    Ok(())
}

/// What `SELECT` alone says.
pub fn oath(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        let selected = select_oath(card)?;
        let version: Vec<String> = selected.version.iter().map(u8::to_string).collect();
        Ok(format!(
            "OATH version: {}\npassword: {}",
            version.join("."),
            if selected.challenge.is_some() {
                "set (ybkit cannot unlock it)"
            } else {
                "not set"
            }
        ))
    })
}

/// A name as text on one line: whoever added the credential chose it.
fn shown(name: &[u8]) -> String {
    String::from_utf8_lossy(name).escape_debug().to_string()
}

fn list(card: &mut dyn Transmit) -> Result<Vec<Listed>, String> {
    let request = apdu(&oath::command::list(), false)?;
    let more = apdu(&oath::command::send_remaining(), false)?;
    let data = expect(card, &request, &more, "OATH list")?;
    response::parse_list(&data).map_err(|error| format!("OATH list: {error}"))
}

/// `LIST` (`ykoath§LIST INSTRUCTION`).
pub fn oath_list(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        open_oath(card)?;
        let listed = list(card)?;
        if listed.is_empty() {
            return Ok("no OATH account".to_owned());
        }
        let lines: Vec<String> = listed
            .iter()
            .map(|account| {
                let kind = match account.kind() {
                    Some(Kind::Totp) => "TOTP",
                    Some(Kind::Hotp) => "HOTP",
                    None => "unknown type",
                };
                let hash = account
                    .algorithm()
                    .map_or_else(|| "unknown hash".to_owned(), |hash| format!("{hash:?}"));
                format!("{}  ({kind}, {hash})", shown(&account.name))
            })
            .collect();
        Ok(lines.join("\n"))
    })
}

/// The period in a name written `period/issuer:account` (`yubico:oath-commands§Put credential`).
fn period(name: &[u8]) -> Option<NonZeroU64> {
    let slash = name.iter().position(|&byte| byte == b'/')?;
    let digits = &name[..slash];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// `CALCULATE ALL` calculates no `HOTP` credential and none that needs a touch (`ykoath§CALCULATE
/// ALL INSTRUCTION`). Those it did calculate are time-based, so one whose name gives another period
/// is calculated again with `CALCULATE` (`yubico:oath-commands§Calculate All`).
pub fn oath_code(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let now = host.now();
    let default = NonZeroU64::new(DEFAULT_PERIOD).ok_or("no default period")?;
    let challenge = oath::command::time_step(now, default);
    let request = oath::command::calculate_all(&challenge, Form::Truncated)
        .map_err(|error| error.to_string())?;
    let request = apdu(&request, false)?;
    let more = apdu(&oath::command::send_remaining(), false)?;
    host.with_card(reader, &mut |card| {
        open_oath(card)?;
        let data = expect(card, &request, &more, "OATH calculate all")?;
        let all = response::parse_calculate_all(&data)
            .map_err(|error| format!("OATH calculate all: {error}"))?;
        let mut lines = Vec::new();
        for (name, outcome) in all {
            let code = match outcome {
                Outcome::Hotp { .. } => "HOTP, not calculated".to_owned(),
                Outcome::TouchRequired { .. } => "needs a touch, not calculated".to_owned(),
                Outcome::Calculated(mut code) => {
                    if let Some(other) = period(&name).filter(|&other| other != default) {
                        let challenge = oath::command::time_step(now, other);
                        let one = oath::command::calculate(&name, &challenge, Form::Truncated)
                            .map_err(|error| error.to_string())?;
                        let data = expect(card, &apdu(&one, false)?, &more, "OATH calculate")?;
                        code = response::parse_calculate(&data)
                            .map_err(|error| format!("OATH calculate: {error}"))?;
                    }
                    code.decimal()
                        .ok_or("OATH calculate: the answer is not a truncated code")?
                }
            };
            lines.push(format!("{}  {code}", shown(&name)));
        }
        Ok(if lines.is_empty() {
            "no OATH account".to_owned()
        } else {
            lines.join("\n")
        })
    })
}
