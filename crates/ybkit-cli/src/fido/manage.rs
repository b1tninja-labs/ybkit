//! What deletes a discoverable credential (`fido:ctap-2.3§6.8.5`), and the fingerprints of
//! `authenticatorBioEnrollment` (`§6.7`). Only the `CTAP` 2.1 commands are sent: the pages served
//! do not give the layout of the `FIDO_2_1_PRE` prototypes for these.

use std::io::{Read, Write};

use ybkit::ctaphid;
use zeroize::Zeroizing;

use super::{
    BIO_ENROLLMENT, CREDENTIAL_MANAGEMENT, Features, Key, Management, authorize, map, ready,
    refused, usable_pin,
};
use crate::admin::{Host, confirm};
use crate::cbor::{self, Value};
use crate::crypto::Protocol;
use crate::report::hex;

/// `deleteCredential` of `authenticatorCredentialManagement`.
const DELETE_CREDENTIAL: u8 = 6;
/// The `fingerprint` modality and its subcommands (`§6.7`).
const FINGERPRINT: u8 = 1;
const ENROLL_BEGIN: u8 = 1;
const ENROLL_CAPTURE_NEXT: u8 = 2;
const CANCEL_ENROLLMENT: u8 = 3;
const ENUMERATE_ENROLLMENTS: u8 = 4;
const SET_FRIENDLY_NAME: u8 = 5;
const REMOVE_ENROLLMENT: u8 = 6;
const GET_SENSOR_INFO: u8 = 7;
/// `CTAP2_ERR_INVALID_OPTION`: what enumerating answers when nothing is enrolled (`§6.7.6`).
const INVALID_OPTION: u8 = 0x2c;
/// The longest name `§6.7.7` asks a platform to send.
const LONGEST_NAME: u64 = 64;
/// More touches than this are not believed.
const CAPTURES: usize = 64;

/// Bytes written as hexadecimal on the command line.
fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

/// Delete the discoverable credential whose whole id is `id`, after showing whose it is.
pub fn delete_credential(
    id: &str,
    path: &str,
    name: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let id = from_hex(id).ok_or(
        "a credential id is the hexadecimal shown by `fido credentials list`; nothing was sent",
    )?;
    let (mut key, features) = ready(path, host)?;
    let Some((command @ ctaphid::AUTHENTICATOR_CREDENTIAL_MANAGEMENT, _)) = features.listing else {
        return Err("this key does not delete credentials; no PIN was asked for".to_owned());
    };
    let protocol = usable_pin(&features, "deleting a credential")?;
    let token = authorize(&mut key, protocol, Some(CREDENTIAL_MANAGEMENT), host)?;
    let mut management = Management {
        key,
        command,
        protocol,
        token,
    };
    let mut found = None;
    'parties: for (rp, hash) in management.parties()? {
        for credential in management.credentials(&rp, &hash)? {
            if credential.id.as_deref() == Some(id.as_slice()) {
                found = Some(credential.line);
                break 'parties;
            }
        }
    }
    let line = found.ok_or("the key has no credential with that id; nothing was deleted")?;
    confirm(
        host,
        "DELETE-CREDENTIAL",
        &format!(
            "This erases this credential from: {name}\n{line}\nIt cannot be restored. Make sure \
             you can sign in there some other way."
        ),
    )?;
    let descriptor = Value::Map(vec![
        (Value::Text("id"), Value::Bytes(&id)),
        (Value::Text("type"), Value::Text("public-key")),
    ]);
    let reply = management
        .begin(DELETE_CREDENTIAL, Some(map(vec![(2, descriptor)])))
        .map_err(|error| {
            format!("{error}. Whether the credential was deleted is unknown; it is not sent again")
        })?;
    match reply.status {
        0 => Ok("the credential is deleted".to_owned()),
        status => Err(format!(
            "{}. Nothing was deleted; if the confirmation took long, run the command again",
            refused("delete credential", status)
        )),
    }
}

/// What a `fido fingerprints` command line asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprints<'a> {
    /// `list`.
    List,
    /// `add <name>`.
    Add(&'a str),
    /// `delete <id>`.
    Delete(&'a str),
    /// `rename <id> <name>`.
    Rename(&'a str, &'a str),
}

impl<'a> Fingerprints<'a> {
    /// The words after `fingerprints`, without `--device`.
    pub fn parse(words: &[&'a str]) -> Option<Self> {
        match *words {
            ["list"] => Some(Self::List),
            ["add", name] if !name.is_empty() => Some(Self::Add(name)),
            ["delete", id] => Some(Self::Delete(id)),
            ["rename", id, name] if !name.is_empty() => Some(Self::Rename(id, name)),
            _ => None,
        }
    }
}

/// A template id and its name as shown.
type Template = (Vec<u8>, String);

/// The bio enrollment command with a token that has the `be` permission.
struct Bio<D> {
    key: Key<D>,
    protocol: Protocol,
    token: Zeroizing<Vec<u8>>,
}

impl<D: Read + Write> Bio<D> {
    /// An authenticated subcommand: the proof is over the modality, the subcommand and its
    /// parameters (`§6.7.4`, `§6.7.6` to `§6.7.8`).
    fn call(&mut self, sub: u8, parameters: Option<Value<'_>>) -> Result<super::Reply, String> {
        let mut message = vec![FINGERPRINT, sub];
        if let Some(parameters) = &parameters {
            message.extend(cbor::encode(parameters));
        }
        let proof = self.protocol.authenticate(&self.token, &message);
        let mut members = vec![
            (1, Value::Unsigned(FINGERPRINT.into())),
            (2, Value::Unsigned(sub.into())),
        ];
        members.extend(parameters.map(|p| (3, p)));
        members.push((4, Value::Unsigned(self.protocol.number())));
        members.push((5, Value::Bytes(&proof)));
        self.key
            .call(ctaphid::AUTHENTICATOR_BIO_ENROLLMENT, Some(&map(members)))
    }

    /// A subcommand that changes something, sent once; success or why not.
    fn change(&mut self, sub: u8, parameters: Value<'_>, what: &str) -> Result<(), String> {
        let reply = self.call(sub, Some(parameters)).map_err(|error| {
            format!("{error}. Whether the {what} took place is unknown; it is not sent again")
        })?;
        match reply.status {
            0 => Ok(()),
            status => Err(refused(what, status)),
        }
    }

    fn enrolled(&mut self) -> Result<Vec<Template>, String> {
        let what = "listing fingerprints";
        let reply = self.call(ENUMERATE_ENROLLMENTS, None)?;
        if reply.status == INVALID_OPTION {
            return Ok(Vec::new());
        }
        let answer = reply.map(what)?;
        let Some(Value::Array(templates)) = answer.member(7) else {
            return Err(format!("{what}: the answer has no list"));
        };
        templates
            .iter()
            .map(|template| {
                let Some(Value::Bytes(id)) = template.member(1) else {
                    return Err(format!("{what}: an entry has no id"));
                };
                let name = match template.member(2) {
                    Some(Value::Text(name)) => name.escape_debug().to_string(),
                    _ => String::new(),
                };
                Ok((id.to_vec(), name))
            })
            .collect()
    }
}

/// `getFingerprintSensorInfo`, which needs no token: the longest name, in bytes.
fn longest_name<D: Read + Write>(key: &mut Key<D>) -> Result<u64, String> {
    let request = map(vec![
        (1, Value::Unsigned(FINGERPRINT.into())),
        (2, Value::Unsigned(GET_SENSOR_INFO.into())),
    ]);
    let reply = key.call(ctaphid::AUTHENTICATOR_BIO_ENROLLMENT, Some(&request))?;
    let answer = reply.map("fingerprint sensor")?;
    Ok(match answer.member(8) {
        Some(Value::Unsigned(n)) => (*n).min(LONGEST_NAME),
        _ => LONGEST_NAME,
    })
}

fn check_name(name: &str, longest: u64) -> Result<(), String> {
    if u64::try_from(name.len()).unwrap_or(u64::MAX) > longest {
        return Err(format!(
            "this key takes a fingerprint name of at most {longest} bytes; nothing was written"
        ));
    }
    Ok(())
}

/// Refuse a key that has no fingerprint commands, or nothing to work on.
fn supported(features: &Features, asked: Fingerprints<'_>) -> Result<(), String> {
    match features.bio {
        None if features.bio_preview => Err(
            "this key offers only the FIDO_2_1_PRE form of fingerprint enrollment, which ybkit \
             does not send; no PIN was asked for"
                .to_owned(),
        ),
        None => Err("this key takes no fingerprints; no PIN was asked for".to_owned()),
        Some(false) if !matches!(asked, Fingerprints::Add(_)) => {
            Err("no fingerprint is enrolled; no PIN was asked for".to_owned())
        }
        Some(_) if !features.permissions => {
            Err("this key gives no token for fingerprints; no PIN was asked for".to_owned())
        }
        Some(_) => Ok(()),
    }
}

/// Carry out one `fido fingerprints` command on the device at `path`, which the command line called
/// `name`.
pub fn fingerprints(
    asked: Fingerprints<'_>,
    path: &str,
    name: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let wanted = match asked {
        Fingerprints::Delete(id) | Fingerprints::Rename(id, _) => Some(from_hex(id).ok_or(
            "a fingerprint id is the hexadecimal shown by `fido fingerprints list`; nothing was sent",
        )?),
        Fingerprints::List | Fingerprints::Add(_) => None,
    };
    let (mut key, features) = ready(path, host)?;
    supported(&features, asked)?;
    let protocol = usable_pin(&features, "fingerprints")?;
    if let Fingerprints::Add(new) | Fingerprints::Rename(_, new) = asked {
        let longest = longest_name(&mut key)?;
        check_name(new, longest)?;
    }
    let token = authorize(&mut key, protocol, Some(BIO_ENROLLMENT), host)?;
    let mut bio = Bio {
        key,
        protocol,
        token,
    };
    if let Fingerprints::Add(new) = asked {
        return enroll(&mut bio, new, host);
    }
    let templates = bio.enrolled()?;
    let Some(wanted) = wanted else {
        let lines: Vec<String> = templates
            .iter()
            .map(|(id, name)| format!("{}  {name}", hex(id)))
            .collect();
        return Ok(if lines.is_empty() {
            "no fingerprint is enrolled".to_owned()
        } else {
            lines.join("\n")
        });
    };
    let (id, old) = templates
        .iter()
        .find(|(id, _)| *id == wanted)
        .ok_or("the key has no fingerprint with that id; nothing was changed")?;
    let shown = format!("{}  {old}", hex(id));
    if let Fingerprints::Rename(_, new) = asked {
        let new_shown = new.escape_debug();
        confirm(
            host,
            "RENAME-FINGERPRINT",
            &format!(
                "This overwrites the name of the fingerprint {shown} with {new_shown} on: {name}"
            ),
        )?;
        let parameters = map(vec![(1, Value::Bytes(id)), (2, Value::Text(new))]);
        bio.change(SET_FRIENDLY_NAME, parameters, "rename")?;
        return Ok("the fingerprint is renamed".to_owned());
    }
    let last = if templates.len() == 1 {
        "\nIt is the only one: after this the key takes the PIN alone."
    } else {
        ""
    };
    confirm(
        host,
        "DELETE-FINGERPRINT",
        &format!("This erases the fingerprint {shown} from: {name}{last}"),
    )?;
    let parameters = map(vec![(1, Value::Bytes(id))]);
    bio.change(REMOVE_ENROLLMENT, parameters, "removal")?;
    Ok("the fingerprint is deleted".to_owned())
}

/// What `lastEnrollSampleStatus` says (`§6.7`).
fn feedback(status: u64) -> &'static str {
    match status {
        0x00 => "good",
        0x01 => "too high",
        0x02 => "too low",
        0x03 => "too far left",
        0x04 => "too far right",
        0x05 => "too fast",
        0x06 => "too slow",
        0x07 => "poor quality",
        0x08 => "too skewed",
        0x09 => "too short",
        0x0a => "it could not be merged",
        0x0b => "this finger is already enrolled",
        0x0d => "no touch",
        0x0e => "lift the finger off between touches",
        _ => "not accepted",
    }
}

/// The samples still wanted, saying how the last one was.
fn sample(answer: &Value<'_>, host: &mut impl Host) -> Result<u64, String> {
    let (Some(Value::Unsigned(status)), Some(Value::Unsigned(left))) =
        (answer.member(5), answer.member(6))
    else {
        return Err("enrolling: the answer gives no progress".to_owned());
    };
    host.say(&format!(
        "that touch: {}; touches still wanted: {left}",
        feedback(*status)
    ));
    Ok(*left)
}

/// `enrollBegin`, `enrollCaptureNextSample` until none is wanted, then the name. A capture that
/// fails cancels the enrollment.
fn enroll<D: Read + Write>(
    bio: &mut Bio<D>,
    name: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let what = "enrolling a fingerprint";
    host.say("Touch the sensor, lift the finger, and repeat until told to stop.");
    let reply = bio.call(ENROLL_BEGIN, None)?;
    let answer = reply.map(what)?;
    let Some(Value::Bytes(id)) = answer.member(4) else {
        return Err("enrolling: the answer has no id".to_owned());
    };
    let id = id.to_vec();
    let mut left = sample(&answer, host)?;
    for _ in 0..CAPTURES {
        if left == 0 {
            break;
        }
        let parameters = map(vec![(1, Value::Bytes(&id))]);
        let reply = bio.call(ENROLL_CAPTURE_NEXT, Some(parameters))?;
        let answer = match reply.map(what) {
            Ok(answer) => answer,
            Err(error) => {
                cancel(&mut bio.key);
                return Err(format!("{error}. No fingerprint was added"));
            }
        };
        left = sample(&answer, host)?;
    }
    if left != 0 {
        cancel(&mut bio.key);
        return Err("the key still wants touches; the enrollment was cancelled".to_owned());
    }
    let parameters = map(vec![(1, Value::Bytes(&id)), (2, Value::Text(name))]);
    bio.change(SET_FRIENDLY_NAME, parameters, "naming")
        .map_err(|error| {
            format!(
                "the fingerprint {} is enrolled, but not named: {error}",
                hex(&id)
            )
        })?;
    Ok(format!("enrolled the fingerprint {}", hex(&id)))
}

/// `cancelCurrentEnrollment`, which takes no token. Its answer changes nothing here.
fn cancel<D: Read + Write>(key: &mut Key<D>) {
    let request = map(vec![
        (1, Value::Unsigned(FINGERPRINT.into())),
        (2, Value::Unsigned(CANCEL_ENROLLMENT.into())),
    ]);
    let _ = key.call(ctaphid::AUTHENTICATOR_BIO_ENROLLMENT, Some(&request));
}
