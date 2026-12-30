//! The `OpenPGP` card application: change and unblock `PIN`s, factory reset. The commands are
//! `gpgkit`'s; section numbers are those of `gnupg:openpgp-card`.

use std::fmt::Write as _;

use gpgkit::{
    AlgorithmAttributes, ApplicationRelatedData, ChangeablePassword, Command, DataObject, Encoding,
    Kdf, KdfAlgorithm, KeyRef, KeyStatus, Password, PasswordFormat, PasswordStatus, Response,
    Status, TouchPolicy, TransferLimits,
};
use ybkit::openpgp::TouchPolicy as YubicoTouch;

use crate::admin::{Host, ask, ask_new, confirm, exchange, select};
use crate::date::utc;
use crate::pcsc::Transmit;
use crate::report::hex;

/// What to do.
#[derive(Debug, Clone, Copy)]
pub enum Action {
    /// `CHANGE REFERENCE DATA` of `PW1`.
    ChangePin,
    /// `CHANGE REFERENCE DATA` of `PW3`.
    ChangeAdminPin,
    /// `VERIFY` of `PW3`, then `RESET RETRY COUNTER`.
    UnblockPin,
    /// `TERMINATE DF` and `ACTIVATE FILE`.
    Reset,
}

impl Action {
    /// The action a word of the command line names.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "change-pin" => Some(Self::ChangePin),
            "change-admin-pin" => Some(Self::ChangeAdminPin),
            "unblock-pin" => Some(Self::UnblockPin),
            "reset" => Some(Self::Reset),
            _ => None,
        }
    }
}

/// The longest password sent: the card's own maximum is read too. Two of these fit one short
/// command, so nothing here needs command chaining.
const LONGEST: usize = 127;
/// How many `GET RESPONSE`s to follow before giving up.
const PARTS: usize = 16;

#[derive(Clone, Copy)]
enum Which {
    User,
    Admin,
}

impl Which {
    const fn name(self) -> &'static str {
        match self {
            Self::User => "user PIN",
            Self::Admin => "admin PIN",
        }
    }

    /// `§4.3.1`.
    const fn shortest(self) -> usize {
        match self {
            Self::User => 6,
            Self::Admin => 8,
        }
    }

    fn check(self, typed: &str) -> Result<(), String> {
        if typed.chars().count() < self.shortest()
            || typed.len() > LONGEST
            || typed.chars().any(char::is_control)
            // A pipe can put a byte order mark before the first line.
            || typed.contains('\u{feff}')
        {
            return Err(format!(
                "an OpenPGP {} is {} to {LONGEST} bytes of text; nothing was sent",
                self.name(),
                self.shortest()
            ));
        }
        Ok(())
    }

    const fn tries(self, status: &PasswordStatus) -> u8 {
        match self {
            Self::User => status.user_tries,
            Self::Admin => status.admin_tries,
        }
    }

    /// Whether `typed` may be sent to this card as it is. A card that expects something else would
    /// count it as a wrong `PIN`.
    fn fits(self, status: &PasswordStatus, typed: &str) -> Result<(), String> {
        let (format, longest) = match self {
            Self::User => (status.user_format, status.user_max_length),
            Self::Admin => (status.admin_format, status.admin_max_length),
        };
        if format != PasswordFormat::Utf8OrDerived {
            return Err(
                "this card takes PINs as PIN blocks, which ybkit does not make; no PIN was sent"
                    .to_owned(),
            );
        }
        if typed.len() > usize::from(longest) {
            return Err(format!(
                "this card takes a {} of at most {longest} bytes; no PIN was sent",
                self.name()
            ));
        }
        Ok(())
    }
}

/// Carry out one action on the card in `reader`.
pub fn run(action: Action, reader: &str, host: &mut impl Host) -> Result<String, String> {
    match action {
        Action::ChangePin => change(ChangeablePassword::User, Which::User, reader, host),
        Action::ChangeAdminPin => change(ChangeablePassword::Admin, Which::Admin, reader, host),
        Action::UnblockPin => unblock(reader, host),
        Action::Reset => reset(reader, host),
    }
}

fn ask_current(host: &mut impl Host, which: Which) -> Result<String, String> {
    let typed = ask(host, &format!("Current {}", which.name()))?;
    which.check(&typed)?;
    Ok(typed)
}

fn change(
    password: ChangeablePassword,
    which: Which,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let current = ask_current(host, which)?;
    let new = ask_new(host, which.name(), |new| which.check(new))?;
    let request = Command::change_password(password, current.as_bytes(), new.as_bytes())
        .map_err(|error| error.to_string())?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let status = ready(card, which)?;
        which.fits(&status, &current)?;
        which.fits(&status, &new)?;
        attempt(card, &request, Some(&status), which, "change PIN")?;
        Ok(format!("the OpenPGP {} is changed", which.name()))
    })
}

/// `SELECT` and one `GET DATA` of the application related data (`6E`, `§4.4.1`). No `PIN`.
pub fn info(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let (data, answer) = read(card, DataObject::ApplicationRelatedData)?;
        if answer != Status::Success {
            return Err(format!(
                "reading the application data: the card answered {:04X}",
                answer.word()
            ));
        }
        let data = ApplicationRelatedData::parse(&data)
            .map_err(|error| format!("reading the application data: {error}"))?;
        Ok(describe(&data))
    })
}

fn describe(data: &ApplicationRelatedData<'_>) -> String {
    let mut text = String::new();
    if let Some(id) = data.application_id {
        // `§4.2.1`: main and secondary version, in binary-coded decimal.
        let [major, minor] = id.version;
        let _ = writeln!(text, "OpenPGP version: {major:x}.{minor:x}");
        let _ = writeln!(text, "manufacturer: {:#06x}", id.manufacturer);
        let _ = writeln!(text, "serial: {}", id.serial);
    }
    if let Some(status) = data.password_status {
        let _ = writeln!(text, "user PIN tries left: {}", status.user_tries);
        let _ = writeln!(
            text,
            "reset code tries left: {}",
            status.resetting_code_tries
        );
        let _ = writeln!(text, "admin PIN tries left: {}", status.admin_tries);
        let _ = writeln!(
            text,
            "user PIN for signing: {}",
            if status.signing_password_stays_verified {
                "once"
            } else {
                "each signature"
            }
        );
    }
    for (name, key) in [
        ("signature", KeyRef::Signature),
        ("decryption", KeyRef::Decryption),
        ("authentication", KeyRef::Authentication),
    ] {
        let _ = writeln!(text, "{name} key:");
        let status = data.key_information.as_ref().and_then(|k| k.status(key));
        let _ = writeln!(
            text,
            "  status: {}",
            match status {
                Some(KeyStatus::NotPresent) => "not present",
                Some(KeyStatus::Generated) => "generated on the card",
                Some(KeyStatus::Imported) => "imported",
                Some(KeyStatus::Other(_)) => "unknown value",
                None => "not reported",
            }
        );
        if let Some(attributes) = data.algorithms.get(key) {
            let _ = writeln!(text, "  algorithm: {}", algorithm(attributes));
        }
        if let Some(prints) = data.fingerprints {
            let print = prints.get(key).map_or_else(
                || "none".to_owned(),
                |bytes| hex(&bytes).to_ascii_uppercase(),
            );
            let _ = writeln!(text, "  fingerprint: {print}");
        }
        if let Some(times) = data.generation_times {
            let time = times.get(key).map_or_else(
                || "not specified".to_owned(),
                |seconds| utc(u64::from(seconds)),
            );
            let _ = writeln!(text, "  generated: {time}");
        }
        let touch = data
            .user_interaction
            .get(key)
            .map_or("not reported", |flag| touch(flag.policy));
        let _ = writeln!(text, "  touch: {touch}");
    }
    text.trim_end().to_owned()
}

fn algorithm(attributes: &AlgorithmAttributes<'_>) -> String {
    match *attributes {
        AlgorithmAttributes::Rsa { modulus_bits, .. } => format!("RSA {modulus_bits}"),
        AlgorithmAttributes::Ec { usage, oid, .. } => attributes.curve().map_or_else(
            || format!("{usage:?}, curve OID {}", hex(oid)),
            |curve| format!("{usage:?}, {curve:?}"),
        ),
        AlgorithmAttributes::Other { id, rest } => format!("algorithm {id:#04x} {}", hex(rest)),
        _ => "unknown".to_owned(),
    }
}

/// The card specification reserves `03` and `04` for one vendor; `yubico:pgp-attestation` names
/// them.
fn touch(policy: TouchPolicy) -> &'static str {
    match policy {
        TouchPolicy::Disabled => "off",
        TouchPolicy::Enabled => "on",
        TouchPolicy::Permanent => "on, permanent",
        TouchPolicy::Other(code) => match YubicoTouch::from_code(code) {
            Some(YubicoTouch::Cached) => "cached",
            Some(YubicoTouch::PermanentCached) => "cached, permanent",
            _ => "unknown value",
        },
    }
}

/// `VERIFY` with `PW3`, then `RESET RETRY COUNTER` with `P1` `02` (`§7.2.2`, `§7.2.4`).
fn unblock(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let admin = ask_current(host, Which::Admin)?;
    let new = ask_new(host, Which::User.name(), |new| Which::User.check(new))?;
    let verify = Command::verify(Password::Admin, admin.as_bytes()).map_err(|e| e.to_string())?;
    let set = Command::reset_retry_counter_as_admin(new.as_bytes()).map_err(|e| e.to_string())?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let status = ready(card, Which::Admin)?;
        Which::Admin.fits(&status, &admin)?;
        Which::User.fits(&status, &new)?;
        attempt(
            card,
            &verify,
            Some(&status),
            Which::Admin,
            "verify admin PIN",
        )?;
        match send(card, &set, Some(&status), "unblock user PIN")?.1 {
            Status::Success => Ok("the OpenPGP user PIN is set and unblocked".to_owned()),
            answer => Err(format!(
                "unblock user PIN: the card answered {:04X}",
                answer.word()
            )),
        }
    })
}

/// `§7.2.16` and `§7.2.17`: `TERMINATE DF` needs `PW3` verified unless `PW3` is blocked, and
/// `ACTIVATE FILE` then puts everything back to its default.
fn reset(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-OPENPGP",
        &format!("This erases the OpenPGP keys, data and PINs on: {reader}"),
    )?;
    let admin = ask(
        host,
        "Admin PIN (leave empty only if it is already blocked)",
    )?;
    if !admin.is_empty() {
        Which::Admin.check(&admin)?;
    }
    host.with_card(reader, &mut |card| {
        match select_status(card)? {
            Status::Success => {}
            // Left terminated by an earlier run: only the second step remains.
            Status::Terminated => return activate(card),
            other => {
                return Err(format!(
                    "SELECT OpenPGP: the card answered {:04X}; nothing else was sent",
                    other.word()
                ));
            }
        }
        let status = password_status(card)?;
        if status.admin_tries > 0 {
            if admin.is_empty() {
                return Err(format!(
                    "the admin PIN is not blocked (tries left: {}), so the card needs it to \
                     reset. ybkit does not block it for you. Nothing was erased",
                    status.admin_tries
                ));
            }
            no_kdf(card)?;
            Which::Admin.fits(&status, &admin)?;
            let verify = Command::verify(Password::Admin, admin.as_bytes())
                .map_err(|error| error.to_string())?;
            attempt(
                card,
                &verify,
                Some(&status),
                Which::Admin,
                "verify admin PIN",
            )?;
        }
        match send(card, &Command::terminate(), None, "TERMINATE DF")?.1 {
            Status::Success => activate(card),
            answer => Err(format!(
                "TERMINATE DF: the card answered {:04X}; nothing was erased",
                answer.word()
            )),
        }
    })
}

fn activate(card: &mut dyn Transmit) -> Result<String, String> {
    let again = "The application is left terminated; run this command again to finish";
    let answer = send(card, &Command::activate(), None, "ACTIVATE FILE")
        .map_err(|error| format!("{error}. {again}"))?
        .1;
    match answer {
        Status::Success => Ok("the OpenPGP application is reset. Its PINs are now the \
             specification's defaults: change them"
            .to_owned()),
        answer => Err(format!(
            "ACTIVATE FILE: the card answered {:04X}. {again}",
            answer.word()
        )),
    }
}

/// Send one command and follow `61xx` with `GET RESPONSE`. A command is one short `APDU`; with
/// `status`, the passwords in it are checked against what the card announces.
fn send(
    card: &mut dyn Transmit,
    command: &Command,
    status: Option<&PasswordStatus>,
    what: &str,
) -> Result<(Vec<u8>, Status), String> {
    let limits = TransferLimits::default();
    let limits = status.map_or(limits, |status| limits.with_password_status(*status));
    let frames = command
        .frame(&limits)
        .map_err(|error| format!("{what}: {error}"))?;
    let [mut bytes] = <[Vec<u8>; 1]>::try_from(frames)
        .map_err(|_| format!("{what}: the command does not fit one APDU"))?;
    let mut data = Vec::new();
    for _ in 0..PARTS {
        let (part, word) = exchange(card, &bytes, what)?;
        data.extend(part);
        let answer = Response {
            data: &[],
            status: Status::from_word(word),
        };
        let Some(next) = answer.follow_up() else {
            return Ok((data, answer.status));
        };
        bytes = next
            .encode(Encoding::Short)
            .map_err(|error| error.to_string())?;
    }
    Err(format!("{what}: the answer does not end"))
}

fn select_status(card: &mut dyn Transmit) -> Result<Status, String> {
    Ok(send(card, &Command::select(), None, "SELECT OpenPGP")?.1)
}

fn select_application(card: &mut dyn Transmit) -> Result<(), String> {
    let bytes = Command::select()
        .encode(Encoding::Short)
        .map_err(|error| error.to_string())?;
    select(card, &bytes, "OpenPGP")
}

fn read(card: &mut dyn Transmit, object: DataObject) -> Result<(Vec<u8>, Status), String> {
    let command = Command::get_data(object).map_err(|error| error.to_string())?;
    send(card, &command, None, "GET DATA")
}

/// The password status bytes (`§4.4.2`): formats, longest lengths and tries left.
fn password_status(card: &mut dyn Transmit) -> Result<PasswordStatus, String> {
    let (data, answer) = read(card, DataObject::PasswordStatus)?;
    if answer != Status::Success {
        return Err(format!(
            "reading the PIN status: the card answered {:04X}; no PIN was sent",
            answer.word()
        ));
    }
    PasswordStatus::parse(&data)
        .map_err(|error| format!("reading the PIN status: {error}; no PIN was sent"))
}

/// Refuse a card with a key derivation function (`§4.3.2`): it expects a derived value, and the
/// `PIN` itself would count as wrong.
fn no_kdf(card: &mut dyn Transmit) -> Result<(), String> {
    let (data, answer) = read(card, DataObject::Kdf)?;
    let plain = match answer {
        Status::ReferencedDataNotFound => true,
        Status::Success => {
            Kdf::parse(&data)
                .map_err(|error| format!("reading the KDF object: {error}; no PIN was sent"))?
                .algorithm
                == KdfAlgorithm::None
        }
        other => {
            return Err(format!(
                "reading the KDF object: the card answered {:04X}; no PIN was sent",
                other.word()
            ));
        }
    };
    if plain {
        Ok(())
    } else {
        Err("this card derives its PINs (KDF), which ybkit cannot do; no PIN was sent".to_owned())
    }
}

/// Everything read before a `PIN` of the kind `which` is compared by the card.
fn ready(card: &mut dyn Transmit, which: Which) -> Result<PasswordStatus, String> {
    let status = password_status(card)?;
    no_kdf(card)?;
    if which.tries(&status) == 0 {
        return Err(format!(
            "the {} is blocked (tries left: 0); no PIN was sent",
            which.name()
        ));
    }
    Ok(status)
}

/// Send a command that carries a `PIN` the card compares. On failure say how many tries are left.
fn attempt(
    card: &mut dyn Transmit,
    command: &Command,
    status: Option<&PasswordStatus>,
    which: Which,
    what: &str,
) -> Result<(), String> {
    let answer = send(card, command, status, what)?.1;
    let name = which.name();
    let why = match answer {
        Status::Success => return Ok(()),
        Status::NotVerified { retries } => format!("{name} tries left: {retries}"),
        Status::AuthenticationBlocked => format!("the {name} is blocked"),
        // This status word carries no count, so the count is read again. Nothing is retried.
        Status::SecurityStatusNotSatisfied => match password_status(card) {
            Ok(now) => format!(
                "the {name} was not accepted. Tries left: {}",
                which.tries(&now)
            ),
            Err(_) => format!("the {name} was not accepted. Tries left: unknown"),
        },
        _ => "not done".to_owned(),
    };
    Err(format!(
        "{what}: the card answered {:04X}: {why}",
        answer.word()
    ))
}
