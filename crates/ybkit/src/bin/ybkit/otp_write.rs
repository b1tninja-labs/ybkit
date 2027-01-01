//! `OTP` slots over `CCID`: write one as `HOTP`, challenge-response, Yubico `OTP` or a static
//! password, and ask one for an `HMAC-SHA1` response. The bytes are built by `ybkit::otp::program`.
//!
//! A write goes: read the command line, ask for the confirmation words, ask for the secrets, and only
//! then open the reader, `SELECT`, read the status, write once, and check the sequence number.

use std::fmt::Write as _;

use ybkit::otp::config::{
    ACCESS_CODE_LENGTH, ConfigSlot, Fixed, KEY_LENGTH, SlotConfig, UID_LENGTH, crc,
};
use ybkit::otp::program::{self, HMAC_KEY_LENGTH, RESPONSE_LENGTH};
use ybkit::otp::status::{Status, read_status};
use ybkit::{Command, otp};
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{self, Host, USAGE, apdu, ask, ask_new, confirm, exchange, select};
use crate::oath::exchange_secret;
use crate::pcsc::Transmit;

mod slot;

use slot::{Protection, SWITCHES};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verb {
    Chalresp,
    Hotp,
    Yubiotp,
    Static,
    Calculate,
}

/// The words after the slot.
#[derive(Default)]
struct Options<'a> {
    reader: Option<&'a str>,
    public_id: Option<&'a str>,
    challenge: Option<&'a str>,
    digits: Option<&'a str>,
    layout: Option<&'a str>,
    length: Option<&'a str>,
    switches: Vec<&'a str>,
}

impl<'a> Options<'a> {
    /// `None` for a word the verb does not take, one given twice or a missing value.
    fn parse(verb: Verb, mut words: &[&'a str]) -> Option<Self> {
        let switches: &[&str] = match verb {
            Verb::Chalresp => &["--generate", "--touch", "--full-challenge"],
            Verb::Hotp => &["--no-enter"],
            Verb::Yubiotp => &["--generate-private-id", "--generate-key", "--no-enter"],
            Verb::Static => &["--generate", "--no-enter"],
            Verb::Calculate => &[],
        };
        let mut options = Self::default();
        while let [word, rest @ ..] = words {
            words = rest;
            if switches.contains(word) || verb != Verb::Calculate && SWITCHES.contains(word) {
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
                ("--layout", Verb::Static) => &mut options.layout,
                ("--length", Verb::Static) => &mut options.length,
                _ => return None,
            };
            let given = admin::value(words.first())?;
            words = &words[1..];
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
        "delete" => return slot::delete(words, host),
        "swap" => return slot::swap(words, host),
        "settings" => return slot::settings(words, host),
        "ndef" => return slot::ndef(words, host),
        "chalresp" => Verb::Chalresp,
        "hotp" => Verb::Hotp,
        "yubiotp" => Verb::Yubiotp,
        "static" => Verb::Static,
        "calculate" => Verb::Calculate,
        _ => return Err(usage()),
    };
    let (slot, number, words) = parse_slot(words).ok_or_else(usage)?;
    let options = Options::parse(verb, words).ok_or_else(usage)?;
    let reader = options.reader.ok_or_else(usage)?;
    if verb == Verb::Calculate {
        let challenge = options.challenge.ok_or_else(usage)?;
        return calculate(slot, number, challenge, reader, host);
    }
    write(verb, slot, number, &options, reader, host)
}

/// The slot the words start with, and the words after it.
fn parse_slot<'w, 'a>(words: &'w [&'a str]) -> Option<(ConfigSlot, u8, &'w [&'a str])> {
    let [word, rest @ ..] = words else {
        return None;
    };
    let (slot, number) = slot::slot_named(word)?;
    Some((slot, number, rest))
}

/// Hexadecimal, spaces allowed. The bytes can be a secret, so they are wiped when dropped.
pub fn unhex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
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
        Verb::Static => {
            let (password, made) = static_password(options, host)?;
            if made {
                generated.push(format!(
                    "generated password, shown once because --generate was given: {}",
                    *password.text
                ));
            }
            program::static_password(&password.codes, enter)
        }
        Verb::Calculate => None,
    };
    let config = config.ok_or("that cannot be written to a slot; nothing was sent")?;
    Ok((config, generated))
}

/// A static password and the scan codes that type it, both wiped when dropped.
struct Password {
    text: Zeroizing<String>,
    codes: Zeroizing<Vec<u8>>,
}

/// The length of a generated password when none is given.
const GENERATED_LENGTH: usize = 32;
const LETTERS_AND_DIGITS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const MODHEX_LETTERS: &str = "cbdefghijklnrtuv";

/// The password typed or generated, and whether it was generated. No error repeats it.
fn static_password(options: &Options, host: &mut impl Host) -> Result<(Password, bool), String> {
    type Layout = (fn(char) -> Option<u8>, &'static str, &'static str);
    let (code_of, alphabet, takes): Layout = match options.layout {
        None | Some("us") => (
            program::us_scan_code,
            LETTERS_AND_DIGITS,
            "printable ASCII characters and spaces",
        ),
        Some("modhex") => (
            program::modhex_scan_code,
            MODHEX_LETTERS,
            "ModHex letters (cbdefghijklnrtuv)",
        ),
        Some(_) => return Err("--layout is us or modhex; nothing was sent".to_owned()),
    };
    let wrong = || {
        format!(
            "a static password is 1 to {} {takes}; nothing was sent",
            program::PASSWORD_LENGTH
        )
    };
    // Room for all of them at once, so that no copy is left behind by growing.
    let mut codes = Zeroizing::new(Vec::with_capacity(program::PASSWORD_LENGTH));
    let mut encode = |text: &str| {
        codes.clear();
        for c in text.chars() {
            if codes.len() == program::PASSWORD_LENGTH {
                return Err(wrong());
            }
            codes.push(code_of(c).ok_or_else(wrong)?);
        }
        if codes.is_empty() {
            return Err(wrong());
        }
        Ok(())
    };
    let generate = options.has("--generate");
    let text = if generate {
        let length = match options.length {
            None => Some(GENERATED_LENGTH),
            Some(given) => given.parse().ok(),
        }
        .filter(|length| (1..=program::PASSWORD_LENGTH).contains(length))
        .ok_or("--length is 1 to 38; nothing was sent")?;
        generated_password(alphabet, length, host)?
    } else {
        if options.length.is_some() {
            return Err("--length is for --generate; nothing was sent".to_owned());
        }
        ask_new(host, "static password", |typed| {
            if typed.chars().all(|c| code_of(c).is_some())
                && (1..=program::PASSWORD_LENGTH).contains(&typed.len())
            {
                Ok(())
            } else {
                Err(wrong())
            }
        })?
    };
    encode(&text)?;
    Ok((Password { text, codes }, generate))
}

/// `length` characters of `alphabet`, each as likely as any other: a random byte past the last
/// whole run of the alphabet is drawn again.
fn generated_password(
    alphabet: &str,
    length: usize,
    host: &mut impl Host,
) -> Result<Zeroizing<String>, String> {
    let limit = 256 - 256 % alphabet.len();
    let mut text = Zeroizing::new(String::with_capacity(length));
    while text.len() < length {
        let draw = random::<64>(host)?;
        for &byte in draw.iter() {
            if text.len() < length && usize::from(byte) < limit {
                text.push(char::from(
                    alphabet.as_bytes()[usize::from(byte) % alphabet.len()],
                ));
            }
        }
    }
    Ok(text)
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
    } else if verb == Verb::Static {
        " Which fields hold the password is read from Yubico's manual; how many count as fixed, \
         and that the unused ones type nothing, are inferred: test the slot before relying on it. \
         Anyone who can touch the key can then have it type the password."
    } else {
        ""
    };
    let protection =
        Protection::new(|word| options.has(word)).ok_or_else(|| format!("usage:\n{USAGE}"))?;
    confirm(
        host,
        &format!("OVERWRITE-SLOT-{number}"),
        &format!(
            "This overwrites whatever OTP slot {number} holds, which cannot be read back, on: \
             {reader}. Yubico says writing over USB CCID is disabled after firmware 5.{inferred}"
        ),
    )?;
    protection.confirm(number, host)?;
    let (mut config, generated) = configuration(verb, options, host)?;
    let codes = protection.ask(host)?;
    config.access_code = *codes.stored;
    let mut request = ybkit::otp::slot::write(slot, &config, crc, codes.current.as_deref());
    config.key.zeroize();
    config.uid.zeroize();
    config.access_code.zeroize();
    // In a static password this is part of the secret, and it has no `zeroize`.
    config.fixed = Fixed::default();
    std::hint::black_box(&config.fixed);
    let mut sent = false;
    let done = send_write(reader, &request, host, &mut sent, &|_| Ok(()));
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
    if verb == Verb::Static {
        let (press, layout) = (
            if number == 1 {
                "touch briefly"
            } else {
                "hold the button"
            },
            match options.layout {
                Some("modhex") => "the ModHex letters, in their usual Latin places",
                _ => "a US keyboard layout",
            },
        );
        lines.push(format!(
            "TEST IT before relying on it: {press} for slot {number} in an empty text editor and \
             compare what is typed, to the last character. It was encoded for {layout}."
        ));
    }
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
    allowed: &dyn Fn(Status) -> Result<(), String>,
) -> Result<String, String> {
    let read = apdu(&read_status(), false)?;
    host.with_card(reader, &mut |card| {
        select_otp(card)?;
        let before = exchange(card, &read, "read OTP status")?;
        let before = status(before, "read OTP status")?;
        allowed(before)?;
        let before = before.sequence;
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
