//! `ybkit hsmauth ...`: the `YubiHSM` Auth application. The bytes are built by `ybkit::hsmauth`.
//!
//! `info` and `credentials list` read. Each other command sends the one command it names, once,
//! after its confirmation word. Before a management key is asked for, the card is asked how many
//! tries are left, and nothing is sent with a key when none are. Keys and passwords are read from
//! standard input as hexadecimal, never from the command line.

use ybkit::hsmauth::{self, AES128, Aes128Credential, KEY_LENGTH, LABEL_LIMIT, Listed};
use zeroize::Zeroizing;

use crate::admin::{Host, apdu, ask, ask_new, confirm, exchange, select};
use crate::info::fetch;
use crate::names::{self, shown};
use crate::oath::exchange_secret;
use crate::otp_write::unhex;
use crate::pcsc::Transmit;

/// `GET RESPONSE`, as `info` sends it. No page says how a long list is continued.
const MORE: [u8; 4] = [0x00, 0xc0, 0x00, 0x00];

const USAGE: &str = "usage:
  ybkit hsmauth info                                      --reader <name>
  ybkit hsmauth reset                                     --reader <name>
  ybkit hsmauth credentials list                          --reader <name>
  ybkit hsmauth credentials symmetric <label> [--touch]   --reader <name>
  ybkit hsmauth credentials delete <label as listed>      --reader <name>
  ybkit hsmauth access change-management-key              --reader <name>
Keys and passwords are read from standard input as 32 hexadecimal digits; the word default means
the factory management key.";

type Key = Zeroizing<[u8; KEY_LENGTH]>;

/// Carry out `hsmauth ...`; `words` is what lies between that word and `--reader`.
pub fn run(words: &[&str], reader: &str, host: &mut impl Host) -> Result<String, String> {
    match *words {
        ["info"] => info(reader, host),
        ["reset"] => reset(reader, host),
        ["credentials", "list"] => list(reader, host),
        ["credentials", "symmetric", label] => add(label, false, reader, host),
        ["credentials", "symmetric", label, "--touch"]
        | ["credentials", "symmetric", "--touch", label] => add(label, true, reader, host),
        ["credentials", "delete", label] => delete(label, reader, host),
        ["access", "change-management-key"] => change_management_key(reader, host),
        _ => Err(USAGE.to_owned()),
    }
}

fn open(card: &mut dyn Transmit) -> Result<(), String> {
    select(card, &apdu(&hsmauth::select(), false)?, "YubiHSM Auth")
}

/// Send one read and return the data of a success.
fn read(card: &mut dyn Transmit, command: &ybkit::Command, what: &str) -> Result<Vec<u8>, String> {
    match fetch(card, &apdu(command, false)?, &MORE, what)? {
        (data, 0x9000) => Ok(data),
        (_, word) => Err(format!("{what}: the card answered {word:04X}")),
    }
}

/// Management key tries left (`yubico:hsmauth-mgmt-key-retries`).
fn tries(card: &mut dyn Transmit) -> Result<u8, String> {
    let what = "YubiHSM Auth management key tries";
    match read(card, &hsmauth::management_key_retries(), what)?[..] {
        [left] => Ok(left),
        _ => Err(format!("{what}: the answer is not one byte")),
    }
}

fn credentials(card: &mut dyn Transmit) -> Result<Vec<Listed>, String> {
    let what = "YubiHSM Auth list";
    let data = read(card, &hsmauth::list(), what)?;
    hsmauth::parse_list(&data).map_err(|error| format!("{what}: {error}"))
}

fn touch_word(touch: u8) -> String {
    match touch {
        0 => "no touch".to_owned(),
        1 => "needs a touch".to_owned(),
        other => format!("touch byte {other:02x}"),
    }
}

fn line(entry: &Listed) -> String {
    let kind = if entry.key_type == AES128 {
        "AES-128".to_owned()
    } else {
        format!("key type {:02x}", entry.key_type)
    };
    format!(
        "{}  ({kind}, {}, {} password tries left)",
        shown(&entry.label),
        touch_word(entry.touch),
        entry.retries
    )
}

/// The version and the management key tries (`yubico:hsmauth-version`).
fn info(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        open(card)?;
        let what = "YubiHSM Auth version";
        let version = read(card, &hsmauth::version(), what)?;
        let [major, minor, patch] = version[..] else {
            return Err(format!("{what}: the answer is not three bytes"));
        };
        let left = tries(card)?;
        Ok(format!(
            "YubiHSM Auth version: {major}.{minor}.{patch}\nmanagement key tries left: {left}"
        ))
    })
}

fn list(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        open(card)?;
        let listed = credentials(card)?;
        Ok(if listed.is_empty() {
            "no credentials".to_owned()
        } else {
            listed.iter().map(line).collect::<Vec<_>>().join("\n")
        })
    })
}

/// `yubico:hsmauth-reset`.
fn reset(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-HSMAUTH",
        &format!(
            "This erases EVERY YubiHSM Auth credential and puts the management key back to the \
             factory one on: {reader}"
        ),
    )?;
    let reset = apdu(&hsmauth::reset(), false)?;
    host.with_card(reader, &mut |card| {
        open(card)?;
        match exchange(card, &reset, "YubiHSM Auth reset")?.1 {
            0x9000 => Ok("the YubiHSM Auth application is reset".to_owned()),
            word => Err(format!("YubiHSM Auth reset: the card answered {word:04X}")),
        }
    })
}

/// A label that is listed as it is typed and fits.
fn check_label(label: &str) -> Result<(), String> {
    names::typed(label)?;
    if label.is_empty() || label.len() > LABEL_LIMIT || label.starts_with("--") {
        return Err(format!(
            "a label is 1 to {LABEL_LIMIT} bytes and does not start with --; nothing was sent"
        ));
    }
    Ok(())
}

/// Read the list and the tries in one connection, before anything is asked for. `found` judges the
/// list. A blocked management key ends it here.
fn look(
    reader: &str,
    host: &mut impl Host,
    mut found: impl FnMut(&[Listed]) -> Result<String, String>,
) -> Result<(), String> {
    let mut left = 0;
    let text = host.with_card(reader, &mut |card| {
        open(card)?;
        let text = found(&credentials(card)?)?;
        left = tries(card)?;
        Ok(text)
    })?;
    if !text.is_empty() {
        host.say(&text);
    }
    say_tries(host, left)
}

fn say_tries(host: &mut impl Host, left: u8) -> Result<(), String> {
    host.say(&format!("management key tries left: {left}"));
    if left == 0 {
        return Err(
            "the management key is blocked: only `hsmauth reset`, which erases every credential, \
             clears that; nothing was sent"
                .to_owned(),
        );
    }
    Ok(())
}

/// Sixteen bytes as hexadecimal.
fn key(typed: &str, what: &str) -> Result<Key, String> {
    unhex(typed)
        .and_then(|bytes| <[u8; KEY_LENGTH]>::try_from(bytes.as_slice()).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| format!("{what} is 32 hexadecimal digits; nothing was sent"))
}

/// A management key, or the word `default` for the factory one (`yubico:hsmauth-change-mgmt-key`).
fn management(typed: &str) -> Result<Key, String> {
    if typed == "default" {
        Ok(Zeroizing::new([0; KEY_LENGTH]))
    } else {
        key(typed, "a management key")
    }
}

fn ask_management(host: &mut impl Host) -> Result<Key, String> {
    management(&ask(
        host,
        "Management key (32 hexadecimal digits, or default)",
    )?)
}

fn ask_key(host: &mut impl Host, what: &str) -> Result<Key, String> {
    key(
        &ask(host, &format!("{what} (32 hexadecimal digits)"))?,
        what,
    )
}

/// Send the one command that changes something, which carries secrets.
fn change(
    reader: &str,
    host: &mut impl Host,
    command: &ybkit::Command,
    what: &str,
) -> Result<(), String> {
    host.with_card(reader, &mut |card| {
        open(card)?;
        match exchange_secret(card, command.clone(), what)?.1 {
            0x9000 => Ok(String::new()),
            word => Err(refused(command.ins, word, what)),
        }
    })
    .map(drop)
}

/// The status words of `yubico:hsmauth-add-credential` and `hsmauth-change-mgmt-key`.
fn refused(instruction: u8, word: u16, what: &str) -> String {
    let adding = instruction == hsmauth::Instruction::Add.code();
    let why = match word {
        0x63c0 => {
            ": wrong management key, and it is now blocked; only `hsmauth reset`, which erases \
             every credential, clears that"
                .to_owned()
        }
        0x63c1..=0x63cf => format!(": wrong management key, {} tries left", word & 0x0f),
        0x6983 if adding => ": a credential with that label already exists".to_owned(),
        0x6a84 if adding => ": no space (30 credentials at most)".to_owned(),
        0x6a80 => ": wrong syntax".to_owned(),
        _ => String::new(),
    };
    format!("{what}: the card answered {word:04X}{why}. It is not sent again")
}

/// `yubico:hsmauth-add-credential`.
fn add(label: &str, touch: bool, reader: &str, host: &mut impl Host) -> Result<String, String> {
    check_label(label)?;
    confirm(
        host,
        "ADD-CREDENTIAL",
        &format!("This adds the AES-128 credential \"{label}\" on: {reader}"),
    )?;
    look(reader, host, |listed| {
        if listed.iter().any(|entry| entry.label == label.as_bytes()) {
            Err("a credential with that label already exists; nothing was changed".to_owned())
        } else {
            Ok(String::new())
        }
    })?;
    let management = ask_management(host)?;
    let enc = ask_key(host, "ENC key")?;
    let mac = ask_key(host, "MAC key")?;
    let password = ask_new(
        host,
        "credential password (32 hexadecimal digits)",
        |typed| key(typed, "a credential password").map(drop),
    )?;
    let password = key(&password, "a credential password")?;
    let credential = Aes128Credential {
        label,
        enc: &enc,
        mac: &mac,
        password: &password,
        touch,
    };
    let mut command =
        hsmauth::add_aes128(&management, &credential).map_err(|error| error.to_string())?;
    let sent = change(reader, host, &command, "YubiHSM Auth add");
    zeroize::Zeroize::zeroize(&mut command.data);
    sent.map(|()| format!("the credential \"{label}\" is added"))
}

/// `yubico:hsmauth-delete-credential`.
fn delete(label: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    check_label(label)?;
    look(reader, host, |listed| {
        listed
            .iter()
            .find(|entry| entry.label == label.as_bytes())
            .map(line)
            .ok_or_else(|| "no credential has that label; nothing was changed".to_owned())
    })?;
    confirm(
        host,
        "DELETE-CREDENTIAL",
        &format!("This erases the credential \"{label}\" for good on: {reader}"),
    )?;
    let management = ask_management(host)?;
    let mut command = hsmauth::delete(&management, label).map_err(|error| error.to_string())?;
    let sent = change(reader, host, &command, "YubiHSM Auth delete");
    zeroize::Zeroize::zeroize(&mut command.data);
    sent.map(|()| format!("the credential \"{label}\" is deleted"))
}

/// `yubico:hsmauth-change-mgmt-key`.
fn change_management_key(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "CHANGE-MANAGEMENT-KEY",
        &format!(
            "This replaces the YubiHSM Auth management key on: {reader}. A lost management key \
             cannot be recovered: only `hsmauth reset`, which erases every credential, works \
             without it."
        ),
    )?;
    let mut left = 0;
    host.with_card(reader, &mut |card| {
        open(card)?;
        left = tries(card)?;
        Ok(String::new())
    })?;
    say_tries(host, left)?;
    let current = ask_management(host)?;
    let new = ask_new(
        host,
        "management key (32 hexadecimal digits, or default)",
        |typed| management(typed).map(drop),
    )?;
    let new = management(&new)?;
    let mut command =
        hsmauth::change_management_key(&current, &new).map_err(|error| error.to_string())?;
    let sent = change(reader, host, &command, "YubiHSM Auth change management key");
    zeroize::Zeroize::zeroize(&mut command.data);
    sent.map(|()| "the management key is changed".to_owned())
}
