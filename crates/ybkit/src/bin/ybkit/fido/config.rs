//! `authenticatorConfig` (`fido:ctap-2.3§6.11`): enterprise attestation, always-require-user-
//! verification, and the minimum `PIN` length and forced `PIN` change.
//!
//! Each command reads `authenticatorGetInfo` to refuse what must not be sent, asks for its word,
//! then for the `PIN`, sends the one subcommand once, and reads again to see whether the key took
//! it. All need a `PIN` to be set.

use std::io::{Read, Write};

use ybkit::ctaphid;

use super::{
    AUTHENTICATOR_CONFIGURATION, Features, Key, authorize, map, ready, refused, usable_pin,
};
use crate::admin::{Host, confirm};
use crate::cbor::{self, Value};

/// The subcommands (`§6.11`).
const ENABLE_ENTERPRISE_ATTESTATION: u8 = 1;
const TOGGLE_ALWAYS_UV: u8 = 2;
const SET_MIN_PIN_LENGTH: u8 = 3;
/// The longest minimum `PIN` length taken: the longest `PIN` (`§6.5.1`).
const LONGEST_MINIMUM: u64 = 63;
/// The longest `RP ID` taken, the length of a `DNS` name.
const LONGEST_RP_ID: usize = 253;

/// What to tell the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// `enableEnterpriseAttestation`.
    EnterpriseAttestation,
    /// `toggleAlwaysUv`.
    AlwaysUv,
    /// `setMinPINLength` with `forceChangePin` alone.
    ForcePin,
    /// `setMinPINLength` with `newMinPINLength`, and the `RP ID`s that may read it.
    MinPinLength(u64, Vec<String>),
}

impl Change {
    /// `set-min-length <length> [--rp-id <id>]...`; `words` is what follows the verb.
    pub fn min_length(words: &[&str]) -> Option<Self> {
        let (&length, mut rest) = words.split_first()?;
        let length = length.parse().ok()?;
        let mut rp_ids = Vec::new();
        while let ["--rp-id", id, more @ ..] = rest {
            crate::admin::value(Some(id))?;
            rp_ids.push((*id).to_owned());
            rest = more;
        }
        rest.is_empty()
            .then_some(Self::MinPinLength(length, rp_ids))
    }

    fn subcommand(&self) -> u8 {
        match self {
            Self::EnterpriseAttestation => ENABLE_ENTERPRISE_ATTESTATION,
            Self::AlwaysUv => TOGGLE_ALWAYS_UV,
            Self::ForcePin | Self::MinPinLength(..) => SET_MIN_PIN_LENGTH,
        }
    }

    /// `subCommandParams`, when this takes any.
    fn parameters(&self) -> Option<Value<'_>> {
        match self {
            Self::EnterpriseAttestation | Self::AlwaysUv => None,
            Self::ForcePin => Some(map(vec![(3, Value::Bool(true))])),
            Self::MinPinLength(length, rp_ids) => {
                let mut members = vec![(1, Value::Unsigned(*length))];
                if !rp_ids.is_empty() {
                    let ids = rp_ids.iter().map(|id| Value::Text(id)).collect();
                    members.push((2, Value::Array(ids)));
                }
                Some(map(members))
            }
        }
    }

    /// Refuse what this key cannot do or what would change nothing; otherwise the word to type and
    /// what is at stake.
    fn check(&self, features: &Features, name: &str) -> Result<(&'static str, String), String> {
        let unsupported =
            || "this key does not support that setting; no PIN was asked for".to_owned();
        let subcommand = u64::from(self.subcommand());
        if !features.config
            || !features.permissions
            || features
                .config_commands
                .as_ref()
                .is_some_and(|commands| !commands.contains(&subcommand))
        {
            return Err(unsupported());
        }
        match self {
            Self::EnterpriseAttestation => match features.enterprise {
                None => Err(unsupported()),
                Some(true) => {
                    Err("enterprise attestation is already enabled; nothing was sent".to_owned())
                }
                Some(false) => Ok((
                    "ENABLE-ENTERPRISE-ATTESTATION",
                    format!(
                        "This enables enterprise attestation on: {name}\nA site may then be sent an \
                         attestation that identifies this key uniquely. It CANNOT be turned off \
                         again except by a FIDO reset, which erases every credential."
                    ),
                )),
            },
            Self::AlwaysUv => {
                let on = features.always_uv.ok_or_else(unsupported)?;
                let effect = if on {
                    "This turns OFF always-require-user-verification: a site that does not ask for \
                     the PIN or a fingerprint will get none."
                } else {
                    "This turns ON always-require-user-verification: every sign-in then needs the \
                     PIN or a fingerprint, and U2F stops working unless the key protects it with a \
                     fingerprint. Some keys do not allow turning it off again."
                };
                Ok(("TOGGLE-ALWAYS-UV", format!("{effect}\nOn: {name}")))
            }
            Self::ForcePin => {
                if !features.set_min_pin {
                    return Err(unsupported());
                }
                Ok((
                    "FORCE-PIN-CHANGE",
                    format!(
                        "After this, the key on {name} does nothing that needs the PIN until the PIN \
                         is changed to a different one (`fido access change-pin`). Whoever cannot \
                         change it there is locked out."
                    ),
                ))
            }
            Self::MinPinLength(length, rp_ids) => {
                if !features.set_min_pin {
                    return Err(unsupported());
                }
                let current = features.min_pin;
                if *length < current || *length > LONGEST_MINIMUM {
                    return Err(format!(
                        "the minimum PIN length can only be raised: it is {current} now, and at most \
                         {LONGEST_MINIMUM}; nothing was sent"
                    ));
                }
                if *length == current && rp_ids.is_empty() {
                    return Err(format!(
                        "the minimum PIN length is already {current}; nothing was sent"
                    ));
                }
                let mut loss = format!(
                    "This sets the minimum PIN length on: {name} to {length} (now {current}).\nIt \
                     can only ever be raised. Only a FIDO reset, which erases every credential, \
                     lowers it again. A PIN shorter than that must be changed before it works."
                );
                if !rp_ids.is_empty() {
                    check_rp_ids(features, rp_ids)?;
                    loss.push_str(
                        "\nThese sites may read the minimum, in place of any set before: ",
                    );
                    loss.push_str(&rp_ids.join(" "));
                }
                Ok(("SET-MIN-PIN-LENGTH", loss))
            }
        }
    }

    /// Whether what `getInfo` says afterwards shows the change.
    fn took(&self, before: &Features, after: &Features) -> bool {
        match self {
            Self::EnterpriseAttestation => after.enterprise == Some(true),
            Self::AlwaysUv => after.always_uv.is_some() && after.always_uv != before.always_uv,
            Self::ForcePin => after.force_change,
            Self::MinPinLength(length, _) => after.min_pin == *length,
        }
    }
}

fn check_rp_ids(features: &Features, rp_ids: &[String]) -> Result<(), String> {
    if !features.min_pin_extension {
        return Err(
            "this key takes no RP ID for the minimum PIN length; nothing was sent".to_owned(),
        );
    }
    if u64::try_from(rp_ids.len()).unwrap_or(u64::MAX) > features.max_rp_ids {
        return Err(format!(
            "this key takes at most {} RP IDs; nothing was sent",
            features.max_rp_ids
        ));
    }
    let well_formed = |id: &String| {
        !id.is_empty() && id.len() <= LONGEST_RP_ID && id.bytes().all(|b| b.is_ascii_graphic())
    };
    if !rp_ids.iter().all(well_formed) {
        return Err("an RP ID is a domain name; nothing was sent".to_owned());
    }
    Ok(())
}

/// Send one `authenticatorConfig` subcommand to the device at `path`, which the command line called
/// `name`.
pub fn run(
    change: &Change,
    path: &str,
    name: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    let (mut key, features) = ready(path, host)?;
    let (word, loss) = change.check(&features, name)?;
    let protocol = usable_pin(&features, "this setting")?;
    confirm(host, word, &loss)?;
    let token = authorize(&mut key, protocol, Some(AUTHENTICATOR_CONFIGURATION), host)?;

    let subcommand = change.subcommand();
    let parameters = change.parameters();
    // 32 times `ff`, `0d`, the subcommand, then its parameters as sent (`§6.11`).
    let mut message = vec![0xff; 32];
    message.extend([ctaphid::AUTHENTICATOR_CONFIG, subcommand]);
    if let Some(parameters) = &parameters {
        message.extend(cbor::encode(parameters));
    }
    let proof = protocol.authenticate(&token, &message);
    let mut members = vec![(1, Value::Unsigned(subcommand.into()))];
    members.extend(parameters.map(|p| (2, p)));
    members.push((3, Value::Unsigned(protocol.number())));
    members.push((4, Value::Bytes(&proof)));
    send(&mut key, &map(members))?;

    let after = key
        .features()
        .map_err(|error| format!("the change was sent, but reading it back failed: {error}"))?;
    if !change.took(&features, &after) {
        return Err("the change was sent once, but the key does not report it".to_owned());
    }
    Ok(match change {
        Change::EnterpriseAttestation => "enterprise attestation is enabled".to_owned(),
        Change::AlwaysUv => format!(
            "always-require-user-verification is {}",
            if after.always_uv == Some(true) {
                "on"
            } else {
                "off"
            }
        ),
        Change::ForcePin => "the PIN must now be changed (`fido access change-pin`)".to_owned(),
        Change::MinPinLength(length, _) if after.force_change => format!(
            "the minimum PIN length is {length}; the PIN must now be changed (`fido access \
             change-pin`)"
        ),
        Change::MinPinLength(length, _) => format!("the minimum PIN length is {length}"),
    })
}

fn send<D: Read + Write>(key: &mut Key<D>, request: &Value<'_>) -> Result<(), String> {
    let reply = key
        .call(ctaphid::AUTHENTICATOR_CONFIG, Some(request))
        .map_err(|error| {
            format!("{error}. Whether the key took the change is unknown; it is not sent again")
        })?;
    match reply.status {
        0 => Ok(()),
        status => Err(refused("authenticatorConfig", status)),
    }
}
