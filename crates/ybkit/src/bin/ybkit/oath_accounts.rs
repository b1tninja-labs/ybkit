//! `oath accounts add`, `delete` and `rename` (`yubico:ykoath`, and `yubico:oath-commands` for the
//! rename, which the specification does not have). Each sends the one command it names.
//!
//! The secret is read from standard input as Base32 (`RFC 4648` §6) and never repeated. With
//! `--generate` it is made here instead and printed once, after the card has taken it. An
//! application with a password is unlocked first ([`unlocked_selected`]); nothing that writes is
//! sent unless that succeeds.

use ybkit::oath::command::{self, Credential, Factor, NAME_LIMIT};
use ybkit::oath::{Algorithm, response};
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{self, Host, apdu, ask, confirm, exchange};
use crate::names::{self, shown};
use crate::oath::unlocked_selected;
use crate::pcsc::Transmit;

/// How many continuations to follow before giving up.
const PARTS: usize = 64;
/// `yubico:oath-commands§Put credential`: a shorter secret is padded with zeros to this.
const SHORTEST_KEY: usize = 14;
/// The longest secret whose entry, with the type and digits, has a one-byte length under 128.
const LONGEST_KEY: usize = 125;
/// The period a name without a prefix has (`RFC 6238` §5.2).
const DEFAULT_PERIOD: u32 = 30;

mod uri;

const USAGE: &str = "usage:
  ybkit oath accounts add <account> --reader <name> [--issuer <issuer>] [--oath-type totp|hotp]
                          [--algorithm sha1|sha256|sha512] [--digits 6|7|8] [--period <seconds>]
                          [--touch] [--force] [--generate]
  ybkit oath accounts add --uri [--touch] [--force] --reader <name>
  ybkit oath accounts delete <name as listed> --reader <name>
  ybkit oath accounts rename <name as listed> <new name> --reader <name>
The Base32 secret is read from standard input, never from the command line. --generate makes one
instead and prints it once. --uri reads a whole otpauth:// URI from standard input instead of an
account and its options.";

/// The words of a command line that are not options, and the options.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // one for each switch
struct Line<'a> {
    words: Vec<&'a str>,
    reader: Option<&'a str>,
    issuer: Option<&'a str>,
    kind: Option<&'a str>,
    algorithm: Option<&'a str>,
    digits: Option<&'a str>,
    period: Option<&'a str>,
    touch: bool,
    force: bool,
    generate: bool,
    uri: bool,
}

fn parse<'a>(args: &[&'a str]) -> Result<Line<'a>, String> {
    let usage = || USAGE.to_owned();
    let mut line = Line::default();
    let mut words = args.iter();
    while let Some(&word) = words.next() {
        let slot = match word {
            "--reader" => &mut line.reader,
            "--issuer" => &mut line.issuer,
            "--oath-type" => &mut line.kind,
            "--algorithm" => &mut line.algorithm,
            "--digits" => &mut line.digits,
            "--period" => &mut line.period,
            "--touch" => {
                line.touch = true;
                continue;
            }
            "--generate" => {
                line.generate = true;
                continue;
            }
            "--uri" => {
                line.uri = true;
                continue;
            }
            "--force" => {
                line.force = true;
                continue;
            }
            _ if word.starts_with("--") => return Err(usage()),
            _ => {
                line.words.push(word);
                continue;
            }
        };
        let value = admin::value(words.next()).ok_or_else(usage)?;
        if value.is_empty() || slot.replace(value).is_some() {
            return Err(usage());
        }
    }
    if line.reader.is_none() || line.words.iter().any(|word| word.is_empty()) {
        return Err(usage());
    }
    Ok(line)
}

/// Options only `add` takes.
fn add_only(line: &Line<'_>) -> bool {
    line.issuer.is_some()
        || line.kind.is_some()
        || line.algorithm.is_some()
        || line.digits.is_some()
        || line.period.is_some()
        || line.touch
        || line.force
        || line.generate
        || line.uri
}

/// Carry out `oath accounts ...`; `args` is what follows those words.
pub fn run(args: &[&str], host: &mut impl Host) -> Result<String, String> {
    let usage = || USAGE.to_owned();
    let (&action, rest) = args.split_first().ok_or_else(usage)?;
    let line = parse(rest)?;
    let reader = line.reader.ok_or_else(usage)?;
    match (action, line.words.as_slice()) {
        ("add", &[account]) if !line.uri => add(&line, account, reader, host),
        ("add", &[]) if line.uri => add_uri(&line, reader, host),
        ("delete", &[name]) if !add_only(&line) => delete(name, reader, host),
        ("rename", &[name, new]) if !add_only(&line) => rename(name, new, reader, host),
        _ => Err(usage()),
    }
}

/// The digits before the first `/` of a name, which readers take as its period.
fn period_of(name: &str) -> Option<&str> {
    let (digits, _) = name.split_once('/')?;
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())).then_some(digits)
}

fn fits(name: &str) -> Result<(), String> {
    if name.len() > NAME_LIMIT {
        return Err(format!(
            "with issuer and period the name is {} bytes, over {NAME_LIMIT}; nothing was sent",
            name.len()
        ));
    }
    Ok(())
}

/// `RFC 4648` §6, in either case, with or without the padding; spaces are passed over. Bits left
/// over must be zero (§3.5).
fn base32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut plain = Zeroizing::new(String::with_capacity(text.len()));
    plain.extend(text.chars().filter(|&c| c != ' '));
    let text = plain.as_str();
    let data = text.trim_end_matches('=');
    let padding = text.len() - data.len();
    // Only these remainders of eight characters carry whole bytes.
    if !matches!(data.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return None;
    }
    if padding != 0 && padding != (8 - data.len() % 8) % 8 {
        return None;
    }
    // Room for the padding to the shortest key too, so that the secret is never moved.
    let mut bytes = Zeroizing::new(Vec::with_capacity(data.len().max(SHORTEST_KEY)));
    let (mut held, mut bits) = (0_u32, 0);
    for byte in data.bytes() {
        let value = match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return None,
        };
        held = (held << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from(held >> bits).ok()?);
            held &= (1 << bits) - 1;
        }
    }
    (held == 0).then_some(bytes)
}

/// `RFC 4648` §6, padded.
fn to_base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    for group in bytes.chunks(5) {
        let mut quantum = [0; 8];
        quantum[3..3 + group.len()].copy_from_slice(group);
        let quantum = u64::from_be_bytes(quantum);
        let used = (group.len() * 8).div_ceil(5);
        for at in 0..8 {
            text.push(if at < used {
                char::from(
                    ALPHABET[usize::from((quantum >> (35 - 5 * at)).to_be_bytes()[7] & 0x1f)],
                )
            } else {
                '='
            });
        }
    }
    text
}

/// A new secret as long as the hash's output (`RFC 6238` §5.1; `RFC 4226` §4 asks at least 128
/// bits).
fn generate(algorithm: Algorithm, host: &mut impl Host) -> Result<Zeroizing<Vec<u8>>, String> {
    let length = match algorithm {
        Algorithm::HmacSha1 => 20,
        Algorithm::HmacSha256 => 32,
        Algorithm::HmacSha512 => 64,
    };
    let mut key = Zeroizing::new(vec![0; length]);
    host.random(&mut key)?;
    Ok(key)
}

/// Every name on the card.
fn names(card: &mut dyn Transmit) -> Result<Vec<Vec<u8>>, String> {
    let request = apdu(&command::list(), false)?;
    let more = apdu(&command::send_remaining(), false)?;
    let (mut data, mut status) = exchange(card, &request, "OATH list")?;
    let mut parts = 0;
    while status >> 8 == 0x61 && parts < PARTS {
        let (part, next) = exchange(card, &more, "OATH list")?;
        data.extend(part);
        status = next;
        parts += 1;
    }
    if status != 0x9000 {
        return Err(format!(
            "OATH list: the card answered {status:04X}; nothing was changed"
        ));
    }
    let listed = response::parse_list(&data).map_err(|error| format!("OATH list: {error}"))?;
    Ok(listed.into_iter().map(|account| account.name).collect())
}

/// Send the one command that changes something.
fn change(card: &mut dyn Transmit, bytes: &[u8], what: &str) -> Result<(), String> {
    let status = exchange(card, bytes, what)?.1;
    let meaning = match status {
        0x9000 => return Ok(()),
        0x6a84 => " (no space)",
        0x6984 => " (no such account)",
        0x6982 => " (a password is needed)",
        0x6a80 => " (wrong syntax)",
        _ => "",
    };
    Err(format!("{what}: the card answered {status:04X}{meaning}"))
}

/// `period/issuer:account` (`yubico:oath-commands§Put credential`); a `HOTP` account has no period.
fn full_name(issuer: Option<&str>, account: &str, period: Option<u32>) -> Result<String, String> {
    if issuer.is_some_and(|issuer| issuer.contains(':')) {
        return Err("an issuer has no ':' in it; nothing was sent".to_owned());
    }
    let mut name = issuer.map_or_else(
        || account.to_owned(),
        |issuer| format!("{issuer}:{account}"),
    );
    if period_of(&name).is_some() {
        return Err(
            "a name that starts with digits and '/' would be read as a period; nothing was sent"
                .to_owned(),
        );
    }
    if let Some(period) = period.filter(|&period| period != DEFAULT_PERIOD) {
        name = format!("{period}/{name}");
    }
    fits(&name)?;
    Ok(name)
}

fn add(
    line: &Line<'_>,
    account: &str,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let usage = || USAGE.to_owned();
    if account.starts_with("otpauth:") {
        return Err(
            "a URI holds the secret: leave it off the command line and give --uri; nothing was sent"
                .to_owned(),
        );
    }
    let totp = match line.kind {
        None | Some("totp") => true,
        Some("hotp") => false,
        _ => return Err(usage()),
    };
    let algorithm = match line.algorithm {
        None | Some("sha1") => Algorithm::HmacSha1,
        Some("sha256") => Algorithm::HmacSha256,
        Some("sha512") => Algorithm::HmacSha512,
        _ => return Err(usage()),
    };
    let digits = match line.digits {
        None | Some("6") => 6,
        Some("7") => 7,
        Some("8") => 8,
        _ => return Err(usage()),
    };
    let period = match line.period {
        None => DEFAULT_PERIOD,
        Some(text) if totp => text
            .parse()
            .ok()
            .filter(|&seconds| seconds > 0)
            .ok_or_else(usage)?,
        Some(_) => return Err("a HOTP account has no period; nothing was sent".to_owned()),
    };
    names::typed(account)?;
    line.issuer.map_or(Ok(()), names::typed)?;
    let name = full_name(line.issuer, account, totp.then_some(period))?;
    names::typed(&name)?;
    overwrite(line, &name, reader, host)?;
    let key = if line.generate {
        generate(algorithm, host)?
    } else {
        base32(&ask(host, "Secret (Base32)")?)
            .filter(|key| !key.is_empty())
            .ok_or("that is not a Base32 secret; nothing was sent")?
    };
    let generated = line.generate.then(|| to_base32(&key));
    let account = New {
        name,
        totp,
        algorithm,
        digits,
        key,
        generated,
    };
    put(line, account, reader, host)
}

/// The account is in the URI, so the URI is read before anything can be said about it.
fn add_uri(line: &Line<'_>, reader: &str, host: &mut impl Host) -> Result<String, String> {
    if line.issuer.is_some()
        || line.kind.is_some()
        || line.algorithm.is_some()
        || line.digits.is_some()
        || line.period.is_some()
        || line.generate
    {
        return Err(USAGE.to_owned());
    }
    let account = uri::parse(&ask(host, "otpauth URI")?)?;
    let period = account.totp.then_some(account.period);
    let name = full_name(account.issuer.as_deref(), &account.name, period)?;
    names::typed(&name)?;
    overwrite(line, &name, reader, host)?;
    let account = New {
        name,
        totp: account.totp,
        algorithm: account.algorithm,
        digits: account.digits,
        key: account.key,
        generated: None,
    };
    put(line, account, reader, host)
}

/// With `--force`, ask before an account can be lost.
fn overwrite(
    line: &Line<'_>,
    name: &str,
    reader: &str,
    host: &mut impl Host,
) -> Result<(), String> {
    if !line.force {
        return Ok(());
    }
    confirm(
        host,
        "OVERWRITE-OATH",
        &format!(
            "An account named {} on {reader} is overwritten: its secret is lost.",
            shown(name.as_bytes())
        ),
    )
}

/// An account ready to be written.
struct New {
    name: String,
    totp: bool,
    algorithm: Algorithm,
    digits: u8,
    key: Zeroizing<Vec<u8>>,
    generated: Option<Zeroizing<String>>,
}

fn put(
    line: &Line<'_>,
    account: New,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let New {
        name,
        totp,
        algorithm,
        digits,
        mut key,
        generated,
    } = account;
    if key.len() > LONGEST_KEY {
        return Err("the secret is longer than a command can carry; nothing was sent".to_owned());
    }
    let padded = key.len().max(SHORTEST_KEY);
    key.resize(padded, 0);
    let mut put = command::put(&Credential {
        name: name.as_bytes(),
        algorithm,
        factor: if totp {
            Factor::Totp
        } else {
            Factor::Hotp { initial: None }
        },
        digits,
        key: &key,
        only_increasing: false,
        require_touch: line.touch,
    })
    .map_err(|error| error.to_string())?;
    let bytes = apdu(&put, false).map(Zeroizing::new);
    put.data.zeroize();
    let put = bytes?;
    let (touch, force) = (line.touch, line.force);
    unlocked_selected(reader, host, |card, selected, _| {
        let version = &selected.version;
        // The firmware versions the specification names, against the applet's version.
        if touch && version.as_slice() < [4, 2, 4].as_slice() {
            return Err("--touch needs version 4.2.4; nothing was changed".to_owned());
        }
        if algorithm == Algorithm::HmacSha512 && version.as_slice() < [4, 3, 1].as_slice() {
            return Err("sha512 needs version 4.3.1; nothing was changed".to_owned());
        }
        // `PUT` overwrites without saying so.
        if !force && names(card)?.iter().any(|held| held == name.as_bytes()) {
            return Err(
                "an account of that name exists; --force overwrites it. Nothing was changed"
                    .to_owned(),
            );
        }
        change(card, &put, "OATH add")?;
        let mut said = format!("added {}", shown(name.as_bytes()));
        if let Some(secret) = &generated {
            said.push_str("\ngenerated secret, shown once because --generate was given: ");
            said.push_str(secret);
        }
        Ok(said)
    })
}

fn delete(name: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    names::typed(name)?;
    fits(name)?;
    let request = command::delete(name.as_bytes()).map_err(|error| error.to_string())?;
    let request = apdu(&request, false)?;
    confirm(
        host,
        "DELETE-OATH",
        &format!(
            "This erases the OATH account {} and its secret on: {reader}\nMake sure you can \
             sign in there some other way.",
            shown(name.as_bytes())
        ),
    )?;
    unlocked_selected(reader, host, |card, _, _| {
        change(card, &request, "OATH delete")?;
        Ok(format!("deleted {}", shown(name.as_bytes())))
    })
}

fn rename(name: &str, new: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    names::typed(name)?;
    names::typed(new)?;
    fits(name)?;
    fits(new)?;
    if period_of(name) != period_of(new) {
        return Err(
            "the digits before '/' are the period the codes are made for and cannot change; \
             nothing was sent"
                .to_owned(),
        );
    }
    let request = command::rename(name.as_bytes(), new.as_bytes()).map_err(|e| e.to_string())?;
    let request = apdu(&request, false)?;
    confirm(
        host,
        "RENAME-OATH",
        &format!(
            "This overwrites the name of the OATH account {} with {} on: {reader}",
            shown(name.as_bytes()),
            shown(new.as_bytes())
        ),
    )?;
    unlocked_selected(reader, host, |card, selected, _| {
        // `oath-commands§Rename credential`: firmware 5.3.0.
        if selected.version.as_slice() < [5, 3, 0].as_slice() {
            return Err("rename needs version 5.3.0; nothing was changed".to_owned());
        }
        let held = names(card)?;
        if !held.iter().any(|held| held == name.as_bytes()) {
            return Err("no account of that name; nothing was changed".to_owned());
        }
        if held.iter().any(|held| held == new.as_bytes()) {
            return Err("an account of the new name exists; nothing was changed".to_owned());
        }
        change(card, &request, "OATH rename")?;
        Ok(format!("renamed to {}", shown(new.as_bytes())))
    })
}

#[cfg(test)]
#[path = "oath_accounts_tests.rs"]
mod tests;
