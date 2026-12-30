//! The `OpenPGP` card application: change and unblock `PIN`s, factory reset. The commands are
//! `gpgkit`'s; section numbers are those of `gnupg:openpgp-card`.

pub mod manage;
pub mod retries;

use std::fmt::Write as _;

use gpgkit::{
    AlgorithmAttributes, ApplicationRelatedData, CardholderData, ChangeablePassword, Command,
    DataObject, EcUse, Encoding, Kdf, KdfAlgorithm, KdfHash, KeyRef, KeyStatus, Password,
    PasswordFormat, PasswordStatus, Response, Sex, Status, TouchPolicy, TransferLimits,
};
use ybkit::openpgp::TouchPolicy as YubicoTouch;
use zeroize::{Zeroize, Zeroizing};

use crate::admin::{Host, ask, ask_new, confirm, exchange, select};
use crate::crypto::{self, Hash};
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

/// The longest password taken: the card's own maximum is read too. Two of these, or two derived
/// values, fit one short command, so nothing here needs command chaining.
const LONGEST: usize = 127;
/// The most octets a `KDF` is followed to hash: the largest count `RFC 4880` §3.7.1.3 can code.
const MOST_HASHED: u32 = 65_011_712;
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

    /// Whether `value` may be sent to this card. A card that expects something else would count it
    /// as a wrong `PIN`.
    fn fits(self, status: &PasswordStatus, value: &[u8]) -> Result<(), String> {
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
        if value.len() > usize::from(longest) {
            return Err(format!(
                "this card takes a {} of at most {longest} bytes; no PIN was sent",
                self.name()
            ));
        }
        Ok(())
    }
}

/// The key derivation function of a card (`§4.3.2`): the card compares what it gives, not the
/// `PIN`.
struct Derivation {
    hash: Hash,
    count: u32,
    user_salt: Vec<u8>,
    admin_salt: Vec<u8>,
    /// The salt of the resetting code (`85`), which a card may leave out.
    reset_salt: Option<Vec<u8>>,
}

/// What is sent for `typed`: the `PIN` itself, or its derived value.
fn value(kdf: Option<&Derivation>, which: Which, typed: &str) -> Zeroizing<Vec<u8>> {
    match kdf {
        None => Zeroizing::new(typed.as_bytes().to_vec()),
        Some(kdf) => {
            let salt = match which {
                Which::User => &kdf.user_salt,
                Which::Admin => &kdf.admin_salt,
            };
            crypto::s2k(kdf.hash, kdf.count, salt, typed.as_bytes())
        }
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

fn ask_current(host: &mut impl Host, which: Which) -> Result<Zeroizing<String>, String> {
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
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let (status, kdf) = ready(card, which)?;
        let current = value(kdf.as_ref(), which, &current);
        let new = value(kdf.as_ref(), which, &new);
        which.fits(&status, &current)?;
        which.fits(&status, &new)?;
        let request = Command::change_password(password, &current, &new)
            .map_err(|error| error.to_string())?;
        attempt(card, &request, Some(&status), which, "change PIN")?;
        Ok(format!("the OpenPGP {} is changed", which.name()))
    })
}

/// `SELECT`, then `GET DATA` of the application related data (`6E`, `§4.4.1`), the cardholder
/// data, the `URL`, the login data and the signature counter. No `PIN`.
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
        let mut text = describe(&data);
        cardholder(card, &mut text)?;
        let _ = write!(
            text,
            "\nsignatures made: {}",
            manage::keys::signature_count(card)?
        );
        Ok(text)
    })
}

/// One data object for `info`: its bytes, or what to show instead.
fn optional(
    card: &mut dyn Transmit,
    object: DataObject,
) -> Result<Result<Vec<u8>, String>, String> {
    let (data, answer) = read(card, object)?;
    Ok(match answer {
        Status::Success => Ok(data),
        Status::ReferencedDataNotFound => Ok(Vec::new()),
        answer => Err(format!(
            "not read (the card answered {:04X})",
            answer.word()
        )),
    })
}

/// The cardholder data (`65`, `§4.4.3.3` to `§4.4.3.5`), the `URL` (`5F50`) and login data (`5E`).
fn cardholder(card: &mut dyn Transmit, text: &mut String) -> Result<(), String> {
    match optional(card, DataObject::CardholderRelatedData)? {
        Err(why) => {
            let _ = write!(text, "\ncardholder: {why}");
        }
        Ok(data) if data.is_empty() => text.push_str("\ncardholder: not set"),
        Ok(data) => match CardholderData::parse(&data) {
            Err(error) => {
                let _ = write!(text, "\ncardholder: not understood ({error})");
            }
            Ok(holder) => {
                // `§4.4.3.3`: `<<` parts the surname from the forenames and `<` the items.
                let name = holder.name.map_or_else(String::new, |name| {
                    latin1(name).replace("<<", ", ").replace('<', " ")
                });
                let _ = write!(text, "\nname: {}", or_unset(&name));
                let languages = holder.languages.map_or_else(String::new, latin1);
                let _ = write!(text, "\nlanguage preferences: {}", or_unset(&languages));
                let _ = write!(
                    text,
                    "\nsex: {}",
                    match holder.sex {
                        Some(Sex::NotKnown) => "not known",
                        Some(Sex::Male) => "male",
                        Some(Sex::Female) => "female",
                        Some(Sex::NotApplicable) => "not applicable",
                        Some(Sex::Other(_)) => "unknown value",
                        None => "not reported",
                    }
                );
            }
        },
    }
    for (label, object) in [
        ("URL", DataObject::Url),
        ("login data", DataObject::LoginData),
    ] {
        let value = match optional(card, object)? {
            Ok(data) => or_unset(&crate::names::shown(&data)),
            Err(why) => why,
        };
        let _ = write!(text, "\n{label}: {value}");
    }
    Ok(())
}

/// `ISO 8859-1` (`§4.4.3.3`) as text on one line: the card's holder chose it, so it is escaped as
/// an `OATH` name is.
fn latin1(bytes: &[u8]) -> String {
    let text: String = bytes.iter().map(|&byte| char::from(byte)).collect();
    crate::names::shown(text.as_bytes())
}

fn or_unset(value: &str) -> String {
    if value.is_empty() {
        "not set".to_owned()
    } else {
        value.to_owned()
    }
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

pub fn algorithm(attributes: &AlgorithmAttributes<'_>) -> String {
    match *attributes {
        AlgorithmAttributes::Rsa { modulus_bits, .. } => format!("RSA {modulus_bits}"),
        AlgorithmAttributes::Ec { usage, oid, .. } => {
            let usage = match usage {
                EcUse::Ecdh => "ECDH",
                EcUse::Ecdsa => "ECDSA",
            };
            manage::keys::curve_name(oid).map_or_else(
                || format!("{usage}, curve OID {}", hex(oid)),
                |curve| format!("{usage} {curve}"),
            )
        }
        AlgorithmAttributes::Other { id: 22, rest }
            if manage::keys::curve_name(rest.strip_suffix(&[0xff]).unwrap_or(rest))
                == Some("ed25519") =>
        {
            "EdDSA ed25519".to_owned()
        }
        AlgorithmAttributes::Other { id, rest } => format!("algorithm {id:#04x} {}", hex(rest)),
        _ => "unknown".to_owned(),
    }
}

/// The card specification reserves `03` and `04` for one vendor; `yubico:pgp-attestation` names
/// them.
pub fn touch(policy: TouchPolicy) -> &'static str {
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
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let (status, kdf) = ready(card, Which::Admin)?;
        let admin = value(kdf.as_ref(), Which::Admin, &admin);
        let new = value(kdf.as_ref(), Which::User, &new);
        Which::Admin.fits(&status, &admin)?;
        Which::User.fits(&status, &new)?;
        let verify = Command::verify(Password::Admin, &admin).map_err(|e| e.to_string())?;
        let set = Command::reset_retry_counter_as_admin(&new).map_err(|e| e.to_string())?;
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
            let kdf = derivation(card)?;
            let admin = value(kdf.as_ref(), Which::Admin, &admin);
            Which::Admin.fits(&status, &admin)?;
            let verify =
                Command::verify(Password::Admin, &admin).map_err(|error| error.to_string())?;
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
        // The command can carry a PIN.
        bytes.zeroize();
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

/// The card's `KDF` object (`F9`), `None` when `PIN`s go as they are. One that cannot be followed
/// stops everything, since a wrongly made value would count as a wrong `PIN`.
fn derivation(card: &mut dyn Transmit) -> Result<Option<Derivation>, String> {
    let (data, answer) = read(card, DataObject::Kdf)?;
    match answer {
        Status::ReferencedDataNotFound => return Ok(None),
        Status::Success => {}
        other => {
            return Err(format!(
                "reading the KDF object: the card answered {:04X}; no PIN was sent",
                other.word()
            ));
        }
    }
    let kdf = Kdf::parse(&data)
        .map_err(|error| format!("reading the KDF object: {error}; no PIN was sent"))?;
    if kdf.algorithm == KdfAlgorithm::None {
        return Ok(None);
    }
    let (Some(hash), Some(count), Some(user), Some(admin)) =
        (kdf.hash, kdf.iterations, kdf.user_salt, kdf.admin_salt)
    else {
        return Err("the card's KDF object is incomplete; no PIN was sent".to_owned());
    };
    if count > MOST_HASHED {
        return Err(format!(
            "the card's KDF asks for {count} octets to be hashed, more than the {MOST_HASHED} \
             ybkit goes to; no PIN was sent"
        ));
    }
    Ok(Some(Derivation {
        hash: match hash {
            KdfHash::Sha256 => Hash::Sha256,
            KdfHash::Sha512 => Hash::Sha512,
        },
        count,
        user_salt: user.to_vec(),
        admin_salt: admin.to_vec(),
        reset_salt: kdf.resetting_code_salt.map(<[u8]>::to_vec),
    }))
}

/// Everything read before a `PIN` of the kind `which` is compared by the card.
fn ready(
    card: &mut dyn Transmit,
    which: Which,
) -> Result<(PasswordStatus, Option<Derivation>), String> {
    let status = password_status(card)?;
    let kdf = derivation(card)?;
    if which.tries(&status) == 0 {
        return Err(format!(
            "the {} is blocked (tries left: 0); no PIN was sent",
            which.name()
        ));
    }
    Ok((status, kdf))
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
