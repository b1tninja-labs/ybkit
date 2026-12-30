//! The rest of the `OpenPGP` management commands: resetting code, signature `PIN` policy, touch
//! policies, attestation and certificates. Section numbers are those of `gnupg:openpgp-card`;
//! Yubico's additions are from `yubico:pgp-attestation`, built by `ybkit`.
//!
//! A card with a key derivation function (`§4.3.2`) is sent the derived value of each `PIN` and
//! code, as the parent module makes it; the resetting code has its own salt.

pub mod keys;
pub mod pem;

pub use pem::FILE_LIMIT;

use std::fmt::Write as _;

use gpgkit::{
    ApplicationRelatedData, Command, DataObject, Encoding, KeyRef, KeyStatus, Occurrence, Password,
    PasswordFormat, PasswordStatus, Status, TouchPolicy as CardTouch, TransferLimits,
};
use ybkit::openpgp::{
    self as yubico, AttestationKeyData, AttestedKey, MAX_CERTIFICATE_LENGTH, TouchPolicy,
    TouchTarget,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    Derivation, LONGEST, Which, attempt, derivation, password_status, read, ready,
    select_application, send, touch, value,
};
use crate::admin::{Host, apdu, ask, ask_new, confirm, exchange};
use crate::crypto;
use crate::date::utc;
use crate::pcsc::Transmit;
use crate::report::hex;

/// `§4.3.4`: the shortest resetting code.
const SHORTEST_CODE: usize = 8;
/// The bit of the extended capabilities that lets `C4` be written (`§4.4.3.7`).
const PASSWORD_STATUS_CHANGEABLE: u8 = 0x10;
/// How many `GET RESPONSE`s to follow before giving up.
const PARTS: usize = 16;

/// One of the three keys, or Yubico's attestation key.
#[derive(Debug, Clone, Copy)]
pub enum Slot {
    Key(KeyRef),
    Attestation,
}

impl Slot {
    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "sig" => Self::Key(KeyRef::Signature),
            "dec" => Self::Key(KeyRef::Decryption),
            "aut" => Self::Key(KeyRef::Authentication),
            "att" => Self::Attestation,
            _ => return None,
        })
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Key(KeyRef::Signature) => "signature",
            Self::Key(KeyRef::Decryption) => "decryption",
            Self::Key(KeyRef::Authentication) => "authentication",
            Self::Attestation => "attestation",
        }
    }

    const fn target(self) -> TouchTarget {
        match self {
            Self::Key(KeyRef::Signature) => TouchTarget::Signature,
            Self::Key(KeyRef::Decryption) => TouchTarget::Decryption,
            Self::Key(KeyRef::Authentication) => TouchTarget::Authentication,
            Self::Attestation => TouchTarget::Attestation,
        }
    }
}

/// One command line of this module, without the reader.
#[derive(Debug, Clone, Copy)]
pub enum Manage<'a> {
    ChangeResetCode,
    UnblockWithResetCode,
    SignaturePolicy {
        once: bool,
    },
    SetTouch(Slot, TouchPolicy),
    AttestationKeyInfo,
    Generate(KeyRef, keys::Algorithm),
    KeyInfo(KeyRef),
    /// The user ID of the public key block.
    ExportPublic(&'a str),
    /// The key, and the password to verify first if the person asks for one.
    Attest(KeyRef, Option<Password>),
    Export(Slot),
    Import(Slot, &'a str),
    Delete(KeyRef),
}

impl<'a> Manage<'a> {
    /// The command the words between `openpgp` and `--reader` name.
    pub fn parse(words: &[&'a str]) -> Option<Self> {
        let key = |word| match Slot::parse(word)? {
            Slot::Key(key) => Some(key),
            Slot::Attestation => None,
        };
        Some(match *words {
            ["change-reset-code"] => Self::ChangeResetCode,
            ["unblock-pin", "--reset-code"] => Self::UnblockWithResetCode,
            ["set-signature-policy", policy @ ("once" | "always")] => Self::SignaturePolicy {
                once: policy == "once",
            },
            ["keys", "set-touch", slot, policy] => Self::SetTouch(
                Slot::parse(slot)?,
                match policy {
                    "off" => TouchPolicy::Disabled,
                    "on" => TouchPolicy::Enabled,
                    "fixed" => TouchPolicy::Permanent,
                    "cached" => TouchPolicy::Cached,
                    "cached-fixed" => TouchPolicy::PermanentCached,
                    _ => return None,
                },
            ),
            ["keys", "info", "att"] => Self::AttestationKeyInfo,
            ["keys", "info", slot] => Self::KeyInfo(key(slot)?),
            ["keys", "generate", slot, "--algorithm", algorithm] => {
                Self::Generate(key(slot)?, keys::Algorithm::parse(algorithm)?)
            }
            ["keys", "export-public", "--user-id", user_id] => {
                Self::ExportPublic(crate::admin::value(Some(&user_id))?)
            }
            ["keys", "attest", slot] => Self::Attest(key(slot)?, None),
            ["keys", "attest", slot, "--verify", who] => Self::Attest(
                key(slot)?,
                Some(match who {
                    "user-signing" => Password::UserSigning,
                    "user" => Password::User,
                    "admin" => Password::Admin,
                    _ => return None,
                }),
            ),
            ["certificates", "export", slot] => Self::Export(Slot::parse(slot)?),
            ["certificates", "import", slot, file] if !file.is_empty() => {
                Self::Import(Slot::parse(slot)?, file)
            }
            ["certificates", "delete", slot] => Self::Delete(key(slot)?),
            _ => return None,
        })
    }

    /// Carry the command out on the card in `reader`.
    pub fn run(self, reader: &str, host: &mut impl Host) -> Result<String, String> {
        match self {
            Self::ChangeResetCode => change_reset_code(reader, host),
            Self::UnblockWithResetCode => unblock_with_code(reader, host),
            Self::SignaturePolicy { once } => signature_policy(once, reader, host),
            Self::SetTouch(slot, policy) => set_touch(slot, policy, reader, host),
            Self::AttestationKeyInfo => attestation_key_info(reader, host),
            Self::Generate(key, algorithm) => keys::generate(key, algorithm, reader, host),
            Self::KeyInfo(key) => keys::info(key, reader, host),
            Self::ExportPublic(user_id) => keys::export_public(user_id, reader, host),
            Self::Attest(key, verify) => attest(key, verify, reader, host),
            Self::Export(slot) => export(slot, reader, host),
            Self::Import(slot, file) => import(slot, file, reader, host),
            Self::Delete(key) => delete(key, reader, host),
        }
    }
}

/// Ask for the admin `PIN`. What is sent for it is made once the card's `KDF` object is read.
fn ask_admin(host: &mut impl Host) -> Result<Zeroizing<String>, String> {
    let admin = ask(host, "Admin PIN")?;
    Which::Admin.check(&admin)?;
    Ok(admin)
}

fn check_reset_code(typed: &str) -> Result<(), String> {
    if typed.chars().count() < SHORTEST_CODE
        || typed.len() > LONGEST
        || typed.chars().any(char::is_control)
        || typed.contains('\u{feff}')
    {
        return Err(format!(
            "an OpenPGP reset code is {SHORTEST_CODE} to {LONGEST} bytes of text; nothing was sent"
        ));
    }
    Ok(())
}

/// What is sent for the resetting code: the code itself, or its value derived with the salt the
/// card keeps for it (`85`, `§4.3.2`).
fn reset_value(kdf: Option<&Derivation>, typed: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some(kdf) = kdf else {
        return Ok(Zeroizing::new(typed.as_bytes().to_vec()));
    };
    let salt = kdf
        .reset_salt
        .as_deref()
        .ok_or("the card's KDF object has no salt for the reset code; no PIN was sent")?;
    Ok(crypto::s2k(kdf.hash, kdf.count, salt, typed.as_bytes()))
}

/// The resetting code has the format of the other passwords and its own longest length.
fn reset_code_fits(status: &PasswordStatus, code: &[u8]) -> Result<(), String> {
    if status.user_format != PasswordFormat::Utf8OrDerived {
        return Err(
            "this card takes PINs as PIN blocks, which ybkit does not make; no PIN was sent"
                .to_owned(),
        );
    }
    if code.len() > usize::from(status.resetting_code_max_length) {
        return Err(format!(
            "this card takes a reset code of at most {} bytes; no PIN was sent",
            status.resetting_code_max_length
        ));
    }
    Ok(())
}

/// `VERIFY`, once, of a password the card is ready to compare, derived if the card says so.
fn verify(
    card: &mut dyn Transmit,
    (status, kdf): &(PasswordStatus, Option<Derivation>),
    password: Password,
    typed: &str,
) -> Result<(), String> {
    let which = if password == Password::Admin {
        Which::Admin
    } else {
        Which::User
    };
    let value = value(kdf.as_ref(), which, typed);
    which.fits(status, &value)?;
    let command = Command::verify(password, &value).map_err(|error| error.to_string())?;
    attempt(card, &command, Some(status), which, "verify PIN")
}

/// The reads before the admin `PIN` is compared, then its `VERIFY`.
fn verify_admin(card: &mut dyn Transmit, typed: &str) -> Result<(), String> {
    let prepared = ready(card, Which::Admin)?;
    verify(card, &prepared, Password::Admin, typed)
}

/// Send the frames of one command, stopping at the first answer that is not success.
fn write(card: &mut dyn Transmit, frames: &[Vec<u8>], what: &str) -> Result<(), String> {
    for frame in frames {
        let (_, word) = exchange(card, frame, what)?;
        if word != 0x9000 {
            return Err(format!(
                "{what}: the card answered {word:04X}; it is not sent again"
            ));
        }
    }
    Ok(())
}

fn frames(command: &Command, limits: &TransferLimits) -> Result<Vec<Vec<u8>>, String> {
    command.frame(limits).map_err(|error| error.to_string())
}

/// `PUT DATA` of a simple object, built and checked by `gpgkit`.
fn put(object: DataObject, value: &[u8]) -> Result<Command, String> {
    Command::put_data(object, value).map_err(|error| error.to_string())
}

/// The application related data (`6E`).
fn application_data(card: &mut dyn Transmit) -> Result<Vec<u8>, String> {
    let (data, answer) = read(card, DataObject::ApplicationRelatedData)?;
    if answer == Status::Success {
        Ok(data)
    } else {
        Err(format!(
            "reading the application data: the card answered {:04X}; no PIN was sent",
            answer.word()
        ))
    }
}

fn parse_application(data: &[u8]) -> Result<ApplicationRelatedData<'_>, String> {
    ApplicationRelatedData::parse(data)
        .map_err(|error| format!("reading the application data: {error}; no PIN was sent"))
}

/// `PUT DATA` of the resetting code (`D3`, `§4.3.4`).
fn change_reset_code(reader: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "SET-RESET-CODE",
        &format!(
            "This replaces the OpenPGP reset code on: {reader}\nAnyone who knows the new code \
             can set the user PIN"
        ),
    )?;
    let admin = ask_admin(host)?;
    let code = ask_new(host, "reset code", check_reset_code)?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let prepared = ready(card, Which::Admin)?;
        let (status, kdf) = &prepared;
        let code = reset_value(kdf.as_ref(), &code)?;
        reset_code_fits(status, &code)?;
        let set = put(DataObject::ResettingCode, &code)?;
        let limits = TransferLimits::default().with_password_status(*status);
        let mut set = frames(&set, &limits)?;
        verify(card, &prepared, Password::Admin, &admin)?;
        let written = write(card, &set, "set reset code");
        // The command carries the code.
        set.iter_mut().for_each(Zeroize::zeroize);
        written?;
        Ok("the OpenPGP reset code is set".to_owned())
    })
}

/// `RESET RETRY COUNTER` with `P1` `00`: the resetting code, then the new `PIN` (`§7.2.4`).
fn unblock_with_code(reader: &str, host: &mut impl Host) -> Result<String, String> {
    let code = ask(host, "Reset code")?;
    check_reset_code(&code)?;
    let new = ask_new(host, Which::User.name(), |new| Which::User.check(new))?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let status = password_status(card)?;
        let kdf = derivation(card)?;
        if status.resetting_code_tries == 0 {
            return Err(
                "no reset code is set, or it is blocked (tries left: 0); no code was sent"
                    .to_owned(),
            );
        }
        let code = reset_value(kdf.as_ref(), &code)?;
        let new = value(kdf.as_ref(), Which::User, &new);
        reset_code_fits(&status, &code)?;
        Which::User.fits(&status, &new)?;
        let request = Command::reset_retry_counter_with_code(&code, &new)
            .map_err(|error| error.to_string())?;
        let answer = send(card, &request, Some(&status), "unblock user PIN")?.1;
        if answer == Status::Success {
            return Ok("the OpenPGP user PIN is set and unblocked".to_owned());
        }
        // Read again, not retried: the status word need not carry a count.
        let tries = password_status(card).map_or_else(
            |_| "unknown".to_owned(),
            |now| now.resetting_code_tries.to_string(),
        );
        Err(format!(
            "unblock user PIN: the card answered {:04X}. Reset code tries left: {tries}",
            answer.word()
        ))
    })
}

/// `PUT DATA` of the first password status byte (`C4`, `§4.4.2`).
fn signature_policy(once: bool, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let meaning = if once {
        "one verification of the user PIN then allows ANY NUMBER of signatures"
    } else {
        "the user PIN is then needed for each signature"
    };
    confirm(
        host,
        "SET-SIGNATURE-POLICY",
        &format!("This changes the signature PIN policy on: {reader}\nAfterwards {meaning}"),
    )?;
    let admin = ask_admin(host)?;
    let set = put(DataObject::PasswordStatus, &[u8::from(once)])?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let data = application_data(card)?;
        let changeable = parse_application(&data)?
            .capabilities
            .is_some_and(|c| c.flags & PASSWORD_STATUS_CHANGEABLE != 0);
        if !changeable {
            return Err(
                "this card does not say the signature PIN policy can be changed; no PIN was sent"
                    .to_owned(),
            );
        }
        verify_admin(card, &admin)?;
        write(
            card,
            &frames(&set, &TransferLimits::default())?,
            "set signature policy",
        )?;
        Ok("the signature PIN policy is set".to_owned())
    })
}

/// Refuse to write over a flag the card will not let go of, or one it does not have.
fn touch_can_change(card: &mut dyn Transmit, slot: Slot) -> Result<(), String> {
    let permanent = match slot {
        Slot::Key(key) => {
            let data = application_data(card)?;
            let flag = parse_application(&data)?
                .user_interaction
                .get(key)
                .map(|flag| flag.policy)
                .ok_or("this card reports no touch setting for that key; no PIN was sent")?;
            flag == CardTouch::Permanent
                || flag == CardTouch::Other(TouchPolicy::PermanentCached.code())
        }
        Slot::Attestation => {
            let request = apdu(&yubico::get_touch_policy(TouchTarget::Attestation), true)?;
            let (data, word) = exchange(card, &request, "GET DATA")?;
            if word != 0x9000 {
                return Err(format!(
                    "reading the touch setting: the card answered {word:04X}; no PIN was sent"
                ));
            }
            matches!(
                yubico::parse_touch_policy(TouchTarget::Attestation, &data)
                    .map_err(|e| format!("reading the touch setting: {e}; no PIN was sent"))?,
                TouchPolicy::Permanent | TouchPolicy::PermanentCached
            )
        }
    };
    if permanent {
        Err(
            "the touch setting is permanent and only a factory reset could change it; no PIN was \
             sent"
                .to_owned(),
        )
    } else {
        Ok(())
    }
}

/// `PUT DATA` of a user interaction flag (`D6` to `D9`, `§4.4.3.6`).
fn set_touch(
    slot: Slot,
    policy: TouchPolicy,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let name = slot.name();
    let fixed = matches!(
        policy,
        TouchPolicy::Permanent | TouchPolicy::PermanentCached
    );
    let (word, loss) = if fixed {
        let reset = if matches!(slot, Slot::Attestation) {
            "Yubico says a reset keeps the attestation key; whether it undoes this is not said"
        } else {
            "Only a factory reset, which erases every OpenPGP key, can undo it"
        };
        (
            "PERMANENT-TOUCH",
            format!("This FIXES the touch setting of the {name} key on: {reader}\n{reset}"),
        )
    } else {
        (
            "SET-TOUCH",
            format!("This replaces the touch setting of the {name} key on: {reader}"),
        )
    };
    confirm(host, word, &loss)?;
    let admin = ask_admin(host)?;
    let set = [apdu(
        &yubico::set_touch_policy(slot.target(), policy),
        false,
    )?];
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        touch_can_change(card, slot)?;
        verify_admin(card, &admin)?;
        write(card, &set, "set touch policy")?;
        Ok(format!("the touch setting of the {name} key is set"))
    })
}

/// Send one command and follow `61xx` with `GET RESPONSE` (`§7.2.6`).
fn fetch(card: &mut dyn Transmit, request: Vec<u8>, what: &str) -> Result<(Vec<u8>, u16), String> {
    let mut bytes = request;
    let mut data = Vec::new();
    for _ in 0..PARTS {
        let (part, word) = exchange(card, &bytes, what)?;
        data.extend(part);
        let [high, low] = word.to_be_bytes();
        if high != 0x61 {
            return Ok((data, word));
        }
        bytes = Command::get_response(low)
            .encode(Encoding::Short)
            .map_err(|error| error.to_string())?;
    }
    Err(format!("{what}: the answer does not end"))
}

/// The attestation key's objects `DA` to `DD` and its touch flag (`yubico:pgp-attestation`). No
/// `PIN`.
fn attestation_key_info(reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let mut text = "attestation key:".to_owned();
        for (name, item) in [
            ("algorithm attributes", AttestationKeyData::Algorithm),
            ("fingerprint", AttestationKeyData::Fingerprint),
            ("CA fingerprint", AttestationKeyData::CaFingerprint),
            ("generated", AttestationKeyData::GenerationDate),
        ] {
            let request = apdu(&yubico::get_attestation_key_data(item), true)?;
            let (data, word) = fetch(card, request, "GET DATA")?;
            let value = if word != 0x9000 {
                format!("not read (the card answered {word:04X})")
            } else if item == AttestationKeyData::GenerationDate {
                match yubico::parse_generation_date(&data) {
                    Ok(Some(seconds)) => utc(u64::from(seconds)),
                    Ok(None) => "not specified".to_owned(),
                    Err(_) => hex(&data),
                }
            } else {
                hex(&data)
            };
            let _ = write!(text, "\n  {name}: {value}");
        }
        let request = apdu(&yubico::get_touch_policy(TouchTarget::Attestation), true)?;
        let (data, word) = fetch(card, request, "GET DATA")?;
        let value = match data.first() {
            Some(&code) if word == 0x9000 => touch(match code {
                0 => CardTouch::Disabled,
                1 => CardTouch::Enabled,
                2 => CardTouch::Permanent,
                other => CardTouch::Other(other),
            })
            .to_owned(),
            _ => format!("not read (the card answered {word:04X})"),
        };
        let _ = write!(text, "\n  touch: {value}");
        Ok(text)
    })
}

fn occurrence(key: KeyRef) -> Occurrence {
    match key {
        KeyRef::Authentication => Occurrence::First,
        KeyRef::Decryption => Occurrence::Second,
        KeyRef::Signature => Occurrence::Third,
    }
}

/// `SELECT DATA` of the cardholder certificate of `key` (`§7.2.5`). Nothing may be read or written
/// after a failure here: it would reach another key's certificate.
fn select_slot(card: &mut dyn Transmit, key: KeyRef) -> Result<(), String> {
    let request = Command::select_data(DataObject::CardholderCertificate, occurrence(key))
        .map_err(|error| error.to_string())?;
    match send(card, &request, None, "SELECT DATA")?.1 {
        Status::Success => Ok(()),
        answer => Err(format!(
            "SELECT DATA: the card answered {:04X}; no certificate was read or written",
            answer.word()
        )),
    }
}

/// The certificate of `slot` as `PEM`.
fn certificate_pem(card: &mut dyn Transmit, slot: Slot) -> Result<String, String> {
    let request = match slot {
        Slot::Key(key) => {
            select_slot(card, key)?;
            Command::get_data(DataObject::CardholderCertificate)
                .map_err(|error| error.to_string())?
                .encode(Encoding::Short)
                .map_err(|error| error.to_string())?
        }
        Slot::Attestation => apdu(&yubico::get_attestation_certificate(), true)?,
    };
    let (data, word) = fetch(card, request, "GET DATA")?;
    let none = format!("no {} certificate is stored", slot.name());
    match word {
        0x9000 if data.is_empty() => Err(none),
        0x9000 if pem::is_sequence(&data) => Ok(pem::encode(&data)),
        0x9000 => Err(format!(
            "what is stored for the {} key ({} bytes) is not one DER certificate",
            slot.name(),
            data.len()
        )),
        0x6a88 => Err(none),
        word => Err(format!("GET DATA: the card answered {word:04X}")),
    }
}

fn export(slot: Slot, reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        certificate_pem(card, slot)
    })
}

/// The command frames that store `der`, within what the card announces (`§4.4.3.7`, `§6.1`).
fn certificate_frames(
    slot: Slot,
    der: &[u8],
    data: &ApplicationRelatedData<'_>,
) -> Result<Vec<Vec<u8>>, String> {
    let historical = data
        .historical()
        .map_err(|error| format!("reading the historical bytes: {error}; no PIN was sent"))?
        .and_then(|bytes| bytes.capabilities);
    let mut limits = TransferLimits::new(historical, data.extended_length);
    if matches!(slot, Slot::Key(_)) {
        if let Some(capabilities) = data.capabilities {
            limits = limits.with_capabilities(capabilities);
        }
    }
    let command = put(DataObject::CardholderCertificate, der)?;
    let mut frames = command
        .frame(&limits)
        .map_err(|error| format!("{error}; no PIN was sent"))?;
    if matches!(slot, Slot::Attestation) {
        // `gpgkit` does not list Yubico's object `FC`: frame it as the certificate and set `P1`
        // and `P2`, which are all that differ.
        for frame in &mut frames {
            frame[2..4].copy_from_slice(&[0, yubico::ATTESTATION_CERTIFICATE]);
        }
    }
    Ok(frames)
}

/// `PUT DATA` of a cardholder certificate (`7F21`) or of the attestation certificate (`FC`).
fn import(slot: Slot, file: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let der = pem::certificate(&host.read_file(file)?)
        .map_err(|error| format!("{error}; nothing was sent"))?;
    let name = slot.name();
    let (word, loss) = match slot {
        Slot::Key(_) => (
            "OVERWRITE-CERTIFICATE",
            format!("This replaces the {name} certificate on: {reader}"),
        ),
        Slot::Attestation => {
            if der.len() > MAX_CERTIFICATE_LENGTH {
                return Err(format!(
                    "an attestation certificate is at most {MAX_CERTIFICATE_LENGTH} bytes; \
                     nothing was sent"
                ));
            }
            (
                "REPLACE-ATTESTATION-CERTIFICATE",
                format!(
                    "This replaces the attestation certificate on: {reader}\nThe one from the \
                     factory can NEVER be restored, not even by a reset"
                ),
            )
        }
    };
    confirm(host, word, &loss)?;
    let admin = ask_admin(host)?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let data = application_data(card)?;
        let frames = certificate_frames(slot, &der, &parse_application(&data)?)?;
        verify_admin(card, &admin)?;
        if let Slot::Key(key) = slot {
            select_slot(card, key)?;
        }
        write(card, &frames, "store certificate")?;
        Ok(format!("the {name} certificate is stored"))
    })
}

/// `PUT DATA` of the cardholder certificate with no data, which deletes its content (`§4.4.2`,
/// `§7.2.8`).
fn delete(key: KeyRef, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let name = Slot::Key(key).name();
    confirm(
        host,
        "DELETE-CERTIFICATE",
        &format!("This deletes the {name} certificate on: {reader}"),
    )?;
    let admin = ask_admin(host)?;
    let empty = put(DataObject::CardholderCertificate, &[])?;
    let empty = frames(&empty, &TransferLimits::default())?;
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        verify_admin(card, &admin)?;
        select_slot(card, key)?;
        write(card, &empty, "delete certificate")?;
        Ok(format!("the {name} certificate is deleted"))
    })
}

/// `INS FB` (`yubico:pgp-attestation`): the card writes a statement over the key's certificate,
/// which is then read back.
fn attest(
    key: KeyRef,
    verify: Option<Password>,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let name = Slot::Key(key).name();
    confirm(
        host,
        "OVERWRITE-CERTIFICATE",
        &format!("Attesting writes over the {name} certificate on: {reader}"),
    )?;
    let verify = verify
        .map(|password| {
            let which = if password == Password::Admin {
                Which::Admin
            } else {
                Which::User
            };
            let typed = ask(host, &format!("Current {}", which.name()))?;
            which.check(&typed)?;
            Ok::<_, String>((password, which, typed))
        })
        .transpose()?;
    let attested = match key {
        KeyRef::Signature => AttestedKey::Signature,
        KeyRef::Decryption => AttestedKey::Decryption,
        KeyRef::Authentication => AttestedKey::Authentication,
    };
    let request = apdu(&yubico::attest(attested), true)?;
    host.say("if the key waits for a touch, touch it");
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let data = application_data(card)?;
        let status = parse_application(&data)?
            .key_information
            .and_then(|information| information.status(key));
        match status {
            Some(KeyStatus::NotPresent) => {
                return Err(format!("there is no {name} key; nothing else was sent"));
            }
            Some(KeyStatus::Imported) => {
                return Err(format!(
                    "the {name} key was imported, and only a key generated on the card can be \
                     attested; nothing else was sent"
                ));
            }
            _ => {}
        }
        if let Some((password, which, typed)) = &verify {
            let prepared = ready(card, *which)?;
            self::verify(card, &prepared, *password, typed)?;
        }
        match exchange(card, &request, "attest")?.1 {
            0x9000 => {}
            0x6982 => {
                return Err(
                    "attest: the card answered 6982 and wrote nothing. Yubico's page names no PIN \
                     for this; choose one with --verify user-signing|user|admin"
                        .to_owned(),
                );
            }
            word => return Err(format!("attest: the card answered {word:04X}")),
        }
        certificate_pem(card, Slot::Key(key)).map_err(|error| {
            format!(
                "{error}. The statement was written; read it with `openpgp certificates export`"
            )
        })
    })
}
