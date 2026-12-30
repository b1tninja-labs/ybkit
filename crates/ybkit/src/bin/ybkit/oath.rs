//! The `OATH` password (`yubico:ykoath`): unlocking the application with `VALIDATE`, and setting,
//! changing and removing the password with `SET CODE`.
//!
//! Whether a password is set is only known after `SELECT`, and it is asked for while no card is held:
//! one connection to look, then one to do the work.

use ybkit::oath::command;
use ybkit::oath::response::{self, Selected};
use ybkit::oath::{Algorithm, Instruction, Status, status};
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, apdu, ask, ask_new, confirm, exchange};
use crate::crypto::{self, Hash};
use crate::pcsc::Transmit;

/// The longest password taken; the pages give no limit.
const LONGEST: usize = 1024;
/// The length of a challenge sent to the applet (`ykoath§SET CODE INSTRUCTION`).
const CHALLENGE: usize = 8;

/// Select the `OATH` applet and read what it says of itself (`ykoath§SELECT INSTRUCTION`).
pub fn select(card: &mut dyn Transmit) -> Result<Selected, String> {
    let open = apdu(&command::select(), false)?;
    match exchange(card, &open, "SELECT OATH")? {
        (data, 0x9000) => {
            response::parse_select(&data).map_err(|error| format!("SELECT OATH: {error}"))
        }
        (_, status) => Err(format!(
            "SELECT OATH: the card answered {status:04X}; nothing else was sent"
        )),
    }
}

/// The hash the applet validates with. Without the entry, `HMAC-SHA1` is taken.
fn hash(selected: &Selected) -> Result<Hash, String> {
    let Some(byte) = selected.algorithm else {
        return Ok(Hash::Sha1);
    };
    match Algorithm::from_code(byte) {
        Some(Algorithm::HmacSha1) => Ok(Hash::Sha1),
        Some(Algorithm::HmacSha256) => Ok(Hash::Sha256),
        Some(Algorithm::HmacSha512) => Ok(Hash::Sha512),
        None => Err(format!(
            "the OATH application names the unknown algorithm {byte:#04x}; no password was used"
        )),
    }
}

fn check(typed: &str) -> Result<(), String> {
    if typed.is_empty()
        || typed.len() > LONGEST
        || typed.chars().any(char::is_control)
        // A pipe can put a byte order mark before the first line.
        || typed.contains('\u{feff}')
    {
        return Err(format!(
            "an OATH password is 1 to {LONGEST} bytes of text; nothing was sent"
        ));
    }
    Ok(())
}

fn ask_current(host: &mut impl Host) -> Result<Zeroizing<String>, String> {
    let typed = ask(host, "Current OATH password")?;
    check(&typed)?;
    Ok(typed)
}

fn challenge(host: &mut impl Host) -> Result<[u8; CHALLENGE], String> {
    let mut bytes = [0; CHALLENGE];
    host.random(&mut bytes)?;
    Ok(bytes)
}

/// Encode a command that carries a secret, send it, and wipe both copies.
pub fn exchange_secret(
    card: &mut dyn Transmit,
    mut request: ybkit::Command,
    what: &str,
) -> Result<(Vec<u8>, u16), String> {
    let bytes = apdu(&request, false).map(Zeroizing::new);
    request.data.zeroize();
    exchange(card, &bytes?, what)
}

/// `VALIDATE`: answer the applet's challenge, and check that it answers `mine` with the same key
/// (`ykoath§VALIDATE INSTRUCTION`). One try; the pages give no try counter.
fn validate(
    card: &mut dyn Transmit,
    selected: &Selected,
    password: &str,
    mine: [u8; CHALLENGE],
) -> Result<(), String> {
    let Some(theirs) = &selected.challenge else {
        return Err("the OATH application gave no challenge; no password was used".to_owned());
    };
    let hash = hash(selected)?;
    let key = crypto::oath_key(password.as_bytes(), &selected.name);
    let answer = crypto::hmac(hash, key.as_slice(), theirs);
    let request = command::validate(&answer, &mine).map_err(|error| error.to_string())?;
    let (data, word) = exchange_secret(card, request, "OATH validate")?;
    if word != 0x9000 {
        return Err(format!(
            "OATH validate: the card answered {word:04X}; the password is probably wrong. It is not \
             sent again"
        ));
    }
    let theirs = response::parse_validate(&data)
        .map_err(|error| format!("OATH validate: {error}"))?
        .response;
    if !crypto::hmac_matches(hash, key.as_slice(), &mine, &theirs) {
        return Err(
            "OATH validate: the application did not prove that it holds the same key; nothing else \
             was sent"
                .to_owned(),
        );
    }
    Ok(())
}

/// Run `work` on the selected applet, unlocking it first when it has a password. `work` is given
/// the time, read after the password is typed.
pub fn unlocked(
    reader: &str,
    host: &mut impl Host,
    mut work: impl FnMut(&mut dyn Transmit, u64) -> Result<String, String>,
) -> Result<String, String> {
    unlocked_selected(reader, host, |card, _, now| work(card, now))
}

/// [`unlocked`], with what `SELECT` said also given to `work`.
pub fn unlocked_selected(
    reader: &str,
    host: &mut impl Host,
    mut work: impl FnMut(&mut dyn Transmit, &Selected, u64) -> Result<String, String>,
) -> Result<String, String> {
    let mut locked = false;
    let now = host.now();
    let text = host.with_card(reader, &mut |card| {
        let selected = select(card)?;
        locked = selected.challenge.is_some();
        if locked {
            Ok(String::new())
        } else {
            work(card, &selected, now)
        }
    })?;
    if !locked {
        return Ok(text);
    }
    let password = ask_current(host)?;
    let mine = challenge(host)?;
    let now = host.now();
    host.with_card(reader, &mut |card| {
        let selected = select(card)?;
        validate(card, &selected, &password, mine)?;
        work(card, &selected, now)
    })
}

/// Whether the applet has a password now.
fn has_password(reader: &str, host: &mut impl Host) -> Result<bool, String> {
    let mut set = false;
    host.with_card(reader, &mut |card| {
        set = select(card)?.challenge.is_some();
        Ok(String::new())
    })?;
    Ok(set)
}

/// Why `SET CODE` did not succeed (`ykoath§SET CODE INSTRUCTION`).
fn refused(word: u16) -> String {
    let why = match status(Instruction::SetCode, word) {
        Some(Status::ResponseMismatch) => ": the applet calculates another response",
        Some(Status::AuthRequired) => ": it is still locked",
        Some(Status::WrongSyntax) => ": it refused the data",
        _ => "",
    };
    format!("OATH set code: the card answered {word:04X}{why}")
}

/// Set the password, or change it.
pub fn change(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "SET-OATH-PASSWORD",
        &format!(
            "This sets or replaces the OATH password on: {reader}. A forgotten password cannot be \
             recovered: only `oath reset`, which erases every credential, works without it."
        ),
    )?;
    let locked = has_password(reader, host)?;
    let current = if locked {
        Some(ask_current(host)?)
    } else {
        None
    };
    let new = ask_new(host, "OATH password", check)?;
    let mine = challenge(host)?;
    let proof = challenge(host)?;
    host.with_card(reader, &mut |card| {
        let selected = select(card)?;
        match &current {
            Some(current) => validate(card, &selected, current, mine)?,
            None if selected.challenge.is_some() => {
                return Err("the OATH application has a password now; nothing was sent".to_owned());
            }
            None => {}
        }
        // The key is salted with the name `SELECT` gives, and stored as `HMAC-SHA1`.
        let key = crypto::oath_key(new.as_bytes(), &selected.name);
        let response = crypto::hmac(Hash::Sha1, key.as_slice(), &proof);
        let request = command::set_code(Algorithm::HmacSha1, &key, &proof, &response)
            .map_err(|error| error.to_string())?;
        match exchange_secret(card, request, "OATH set code")?.1 {
            0x9000 => Ok("the OATH password is set".to_owned()),
            word => Err(refused(word)),
        }
    })
}

/// Remove the password.
pub fn clear(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "REMOVE-OATH-PASSWORD",
        &format!(
            "This removes the OATH password on: {reader}. Anyone who holds the key can then list \
             its accounts and compute their codes."
        ),
    )?;
    if !has_password(reader, host)? {
        return Err("the OATH application has no password; nothing was changed".to_owned());
    }
    let current = ask_current(host)?;
    let mine = challenge(host)?;
    let remove = apdu(&command::remove_code(), false)?;
    host.with_card(reader, &mut |card| {
        let selected = select(card)?;
        validate(card, &selected, &current, mine)?;
        match exchange(card, &remove, "OATH set code")?.1 {
            0x9000 => Ok("the OATH password is removed".to_owned()),
            word => Err(refused(word)),
        }
    })
}
