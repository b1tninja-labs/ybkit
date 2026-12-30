//! `OTP` slots over `CCID`: write one as `HOTP`, challenge-response or Yubico `OTP`, and ask one for
//! an `HMAC-SHA1` response. The bytes are built by `ybkit::otp::program`.
//!
//! A write goes: read the command line, ask for the confirmation words, ask for the secrets, and only
//! then open the reader, `SELECT`, read the status, write once, and check the sequence number.

use std::fmt::Write as _;

use ybkit::otp::config::{
    ACCESS_CODE_LENGTH, ConfigSlot, KEY_LENGTH, SlotConfig, UID_LENGTH, configure, crc,
};
use ybkit::otp::program::{self, HMAC_KEY_LENGTH, RESPONSE_LENGTH};
use ybkit::otp::status::{Status, read_status};
use ybkit::{Command, otp};
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, USAGE, apdu, ask, ask_new, confirm, exchange, select};
use crate::oath::exchange_secret;
use crate::pcsc::Transmit;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verb {
    Chalresp,
    Hotp,
    Yubiotp,
    Calculate,
}

/// The words after the slot.
#[derive(Default)]
struct Options<'a> {
    reader: Option<&'a str>,
    public_id: Option<&'a str>,
    challenge: Option<&'a str>,
    digits: Option<&'a str>,
    switches: Vec<&'a str>,
}

impl<'a> Options<'a> {
    /// `None` for a word the verb does not take, one given twice or a missing value.
    fn parse(verb: Verb, mut words: &[&'a str]) -> Option<Self> {
        let switches: &[&str] = match verb {
            Verb::Chalresp => &[
                "--generate",
                "--touch",
                "--full-challenge",
                "--new-access-code",
            ],
            Verb::Hotp => &["--no-enter", "--new-access-code"],
            Verb::Yubiotp => &[
                "--generate-private-id",
                "--generate-key",
                "--no-enter",
                "--new-access-code",
            ],
            Verb::Calculate => &[],
        };
        let mut options = Self::default();
        while let [word, rest @ ..] = words {
            words = rest;
            if switches.contains(word) {
                if options.switches.contains(word) {
                    return None;
                }
                options.switches.push(word);
                continue;
            }
            let value = match (*word, verb) {
                ("--reader", _) => &mut options.reader,
                ("--public-id", Verb::Yubiotp) => &mut options.public_id,
                ("--challenge", Verb::Calculate) => &mut options.challenge,
                ("--digits", Verb::Hotp) => &mut options.digits,
                _ => return None,
            };
            let [given, rest @ ..] = words else {
                return None;
            };
            words = rest;
            if value.replace(given).is_some() || given.is_empty() {
                return None;
            }
        }
        Some(options)
    }

    fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }
}

/// Carry out `ybkit otp <verb> <words>`. No error repeats what was typed.
pub fn run(verb: &str, words: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || format!("usage:\n{USAGE}");
    let verb = match verb {
        "chalresp" => Verb::Chalresp,
        "hotp" => Verb::Hotp,
        "yubiotp" => Verb::Yubiotp,
        "calculate" => Verb::Calculate,
        _ => return Err(usage()),
    };
    let [slot, words @ ..] = words else {
        return Err(usage());
    };
    let (slot, number) = match *slot {
        "1" => (ConfigSlot::One, 1),
        "2" => (ConfigSlot::Two, 2),
        _ => return Err(usage()),
    };
    let options = Options::parse(verb, words).ok_or_else(usage)?;
    let reader = options.reader.ok_or_else(usage)?;
    if verb == Verb::Calculate {
        let challenge = options.challenge.ok_or_else(usage)?;
        return calculate(slot, number, challenge, reader, host);
    }
    write(verb, slot, number, &options, reader, host)
}

/// Hexadecimal, spaces allowed. The bytes can be a secret, so they are wiped when dropped.
fn unhex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    // Room for all of it at once, so that no copy is left behind by growing.
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    let mut high = None;
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        let digit = u8::try_from(c.to_digit(16)?).ok()?;
        match high.take() {
            None => high = Some(digit),
            Some(high) => bytes.push(high * 16 + digit),
        }
    }
    high.is_none().then_some(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn exactly<const N: usize>(text: &str, what: &str) -> Result<Zeroizing<[u8; N]>, String> {
    unhex(text)
        .and_then(|bytes| <[u8; N]>::try_from(bytes.as_slice()).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| format!("{what} is {} hexadecimal digits; nothing was sent", N * 2))
}

fn random<const N: usize>(host: &mut impl Host) -> Result<Zeroizing<[u8; N]>, String> {
    let mut bytes = Zeroizing::new([0; N]);
    host.random(bytes.as_mut_slice())
        .map_err(|error| format!("{error}; nothing was sent"))?;
    Ok(bytes)
}

fn ask_secret(host: &mut impl Host) -> Result<Zeroizing<Vec<u8>>, String> {
    let typed = ask(host, "Secret key (hexadecimal, up to 40 digits)")?;
    unhex(&typed)
        .filter(|secret| !secret.is_empty() && secret.len() <= HMAC_KEY_LENGTH)
        .ok_or_else(|| "the secret is 1 to 20 bytes as hexadecimal; nothing was sent".to_owned())
}

/// The configuration the command line asks for, and the lines that show what was generated.
fn configuration(
    verb: Verb,
    options: &Options,
    host: &mut impl Host,
) -> Result<(SlotConfig, Vec<String>), String> {
    let enter = !options.has("--no-enter");
    let mut generated = Vec::new();
    let mut shown = |name: &str, switch: &str, bytes: &[u8]| {
        generated.push(format!(
            "generated {name}, shown once because {switch} was given: {}",
            hex(bytes)
        ));
    };
    let config = match verb {
        Verb::Hotp => {
            let digits = match options.digits {
                None | Some("6") => false,
                Some("8") => true,
                Some(_) => return Err("--digits is 6 or 8; nothing was sent".to_owned()),
            };
            let secret = ask_secret(host)?;
            program::hotp(&secret, digits, enter)
        }
        Verb::Chalresp => {
            let secret = if options.has("--generate") {
                let secret = random::<HMAC_KEY_LENGTH>(host)?;
                let secret = Zeroizing::new(secret.to_vec());
                shown("secret key", "--generate", &secret);
                secret
            } else {
                ask_secret(host)?
            };
            program::challenge_response(
                &secret,
                options.has("--touch"),
                !options.has("--full-challenge"),
            )
        }
        Verb::Yubiotp => {
            let public_id = options
                .public_id
                .and_then(program::modhex_decode)
                .filter(|id| (1..=16).contains(&id.len()))
                .ok_or(
                    "--public-id is 2 to 32 ModHex characters (cbdefghijklnrtuv), an even number; \
                     nothing was sent",
                )?;
            let private_id = if options.has("--generate-private-id") {
                let id = random::<UID_LENGTH>(host)?;
                shown("private identity", "--generate-private-id", id.as_slice());
                id
            } else {
                let typed = ask(host, "Private identity (12 hexadecimal digits)")?;
                exactly(&typed, "the private identity")?
            };
            let key = if options.has("--generate-key") {
                let key = random::<KEY_LENGTH>(host)?;
                shown("AES key", "--generate-key", key.as_slice());
                key
            } else {
                let typed = ask(host, "AES key (32 hexadecimal digits)")?;
                exactly(&typed, "the AES key")?
            };
            program::yubico_otp(&public_id, *private_id, *key, enter)
        }
        Verb::Calculate => None,
    };
    let config = config.ok_or("that cannot be written to a slot; nothing was sent")?;
    Ok((config, generated))
}

fn access_code(text: &str) -> Result<Zeroizing<[u8; ACCESS_CODE_LENGTH]>, String> {
    let code = exactly(text, "an access code")?;
    if *code == [0; ACCESS_CODE_LENGTH] {
        return Err("an access code of zeros is no code; nothing was sent".to_owned());
    }
    Ok(code)
}

fn write(
    verb: Verb,
    slot: ConfigSlot,
    number: u8,
    options: &Options,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let inferred = if verb == Verb::Chalresp {
        " Where this mode keeps its secret is inferred from the OATH-HOTP layout; check the slot \
         with `otp calculate` before relying on it."
    } else {
        ""
    };
    confirm(
        host,
        &format!("OVERWRITE-SLOT-{number}"),
        &format!(
            "This overwrites whatever OTP slot {number} holds, which cannot be read back, on: \
             {reader}. Yubico says writing over USB CCID is disabled after firmware 5.{inferred}"
        ),
    )?;
    let locks = options.has("--new-access-code");
    if locks {
        confirm(
            host,
            &format!("LOCK-SLOT-{number}"),
            "A slot with an access code can be written again only by giving that code. ybkit \
             cannot give it: you will need another tool, and the code.",
        )?;
    }
    let (mut config, generated) = configuration(verb, options, host)?;
    if locks {
        let typed = ask_new(host, "access code (12 hexadecimal digits)", |typed| {
            access_code(typed).map(drop)
        })?;
        config.access_code = *access_code(&typed)?;
    }
    let mut request = configure(slot, &config, crc);
    config.key.zeroize();
    config.uid.zeroize();
    config.access_code.zeroize();
    let mut sent = false;
    let done = send_write(reader, &request, host, &mut sent);
    request.data.zeroize();
    let done = done.map_err(|error| {
        if sent && !generated.is_empty() {
            format!(
                "{error}\nUNCONFIRMED: slot {number} may hold what was generated. Keep it until you \
                 know which the slot holds:\n{}",
                generated.join("\n")
            )
        } else {
            error
        }
    })?;
    let mut lines = vec![format!("OTP slot {number} is written ({done})")];
    lines.extend(generated);
    Ok(lines.join("\n"))
}

fn select_otp(card: &mut dyn Transmit) -> Result<(), String> {
    let command = Command {
        cla: 0x00,
        ins: 0xa4,
        p1: 0x04,
        p2: 0x00,
        data: otp::AID.to_vec(),
    };
    select(card, &apdu(&command, false)?, "OTP")
}

/// The status an answer must hold.
fn status((data, word): (Vec<u8>, u16), what: &str) -> Result<Status, String> {
    if word != 0x9000 {
        return Err(format!("{what}: the card answered {word:04X}"));
    }
    Status::parse(&data).ok_or_else(|| format!("{what}: the answer is not six bytes"))
}

/// Send one configuration. Success is `9000` and a new configuration sequence number
/// (`yubico:otp-commands§Status structure`). `sent` is set once the write is on its way: from then
/// on a failure does not say that the slot is unchanged.
fn send_write(
    reader: &str,
    request: &Command,
    host: &mut impl Host,
    sent: &mut bool,
) -> Result<String, String> {
    let read = apdu(&read_status(), false)?;
    host.with_card(reader, &mut |card| {
        select_otp(card)?;
        let before = exchange(card, &read, "read OTP status")?;
        let before = status(before, "read OTP status")?.sequence;
        let what = "write the OTP slot";
        *sent = true;
        let after = exchange_secret(card, request.clone(), what)
            .and_then(|answer| status(answer, what))
            .map_err(|error| {
                format!(
                    "{error}. The slot is not confirmed written. A slot with an access code, or a \
                     key that does not take this over CCID, refuses"
                )
            })?
            .sequence;
        if after == before {
            return Err(format!(
                "the card answered 9000 but the configuration sequence stayed {before}: the slot \
                 was not confirmed written"
            ));
        }
        Ok(format!("configuration sequence {before} -> {after}"))
    })
}

fn calculate(
    slot: ConfigSlot,
    number: u8,
    challenge: &str,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let request = unhex(challenge)
        .and_then(|challenge| program::calculate(slot, &challenge))
        .ok_or("the challenge is 1 to 64 bytes as hexadecimal; nothing was sent")?;
    let request = apdu(&request, false)?;
    host.with_card(reader, &mut |card| {
        select_otp(card)?;
        match exchange(card, &request, "calculate")? {
            (data, 0x9000) if data.len() == RESPONSE_LENGTH => Ok(hex(&data)),
            (_, 0x9000) => Err(format!(
                "calculate: no response of 20 bytes; is slot {number} set to challenge-response?"
            )),
            (_, word) => Err(format!("calculate: the card answered {word:04X}")),
        }
    })
}
