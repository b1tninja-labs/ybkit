//! `authenticatorReset` and `authenticatorGetInfo` over `CTAPHID` (`fido:ctap-2.3§6.6`, `§6.4`).

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::admin::{Host, confirm};
use crate::cbor::{self, Value};
use crate::device;
use crate::report::hex;

/// Reset the `FIDO` application of the device at `path`, which the command line called `name`.
pub fn reset(path: &str, name: &str, host: &mut impl Host) -> Result<String, String> {
    confirm(
        host,
        "ERASE-FIDO",
        &format!("This erases EVERY FIDO and U2F credential and the FIDO PIN on: {name}"),
    )?;
    host.say(
        "The key accepts this only within 10 seconds of being powered up. Unplug it, plug it \
         back into the same port, then press Enter at once. When it blinks, touch it (some keys \
         want a long touch).",
    );
    host.read_line()?;
    let mut transport = host.open_hid(path)?;
    host.say("Sending the reset. Touch the key now.");
    match device::reset(&mut transport, nonce())? {
        0x00 => Ok("the FIDO application is reset".to_owned()),
        status => Err(format!(
            "FIDO reset: the key answered {status:#04x}: {}",
            meaning(status)
        )),
    }
}

/// Only has to differ from another program's nonce, not to be secret.
fn nonce() -> [u8; 8] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(now.as_nanos() & u128::from(u64::MAX))
        .unwrap_or_default()
        .to_be_bytes()
}

/// What `authenticatorGetInfo` says about the device at `path`. No `PIN` is sent.
pub fn info(path: &str, host: &mut impl Host) -> Result<String, String> {
    let mut transport = host.open_hid(path)?;
    let answer = device::get_info(&mut transport, nonce())?;
    match answer.split_first() {
        Some((0x00, body)) => describe(body),
        Some((status, _)) => Err(format!("FIDO info: the key answered {status:#04x}")),
        None => Err("FIDO info: an empty answer".to_owned()),
    }
}

/// The members of the `authenticatorGetInfo` response (`fido:ctap-2.3§6.4`), by their number.
const MEMBERS: [&str; 31] = [
    "versions",
    "extensions",
    "aaguid",
    "options",
    "maxMsgSize",
    "pinUvAuthProtocols",
    "maxCredentialCountInList",
    "maxCredentialIdLength",
    "transports",
    "algorithms",
    "maxSerializedLargeBlobArray",
    "forcePINChange",
    "minPINLength",
    "firmwareVersion",
    "maxCredBlobLength",
    "maxRPIDsForSetMinPINLength",
    "preferredPlatformUvAttempts",
    "uvModality",
    "certifications",
    "remainingDiscoverableCredentials",
    "vendorPrototypeConfigCommands",
    "attestationFormats",
    "uvCountSinceLastPinEntry",
    "longTouchForReset",
    "encIdentifier",
    "transportsForReset",
    "pinComplexityPolicy",
    "pinComplexityPolicyURL",
    "maxPINLength",
    "encCredStoreState",
    "authenticatorConfigCommands",
];

/// One line for each member. Unnamed members are shown by number, as `§8` has them kept.
fn describe(body: &[u8]) -> Result<String, String> {
    let bad = |why: &str| format!("FIDO info: cannot read the answer: {why}");
    let Value::Map(members) = cbor::parse(body).map_err(bad)? else {
        return Err(bad("it is not a map"));
    };
    let mut text = String::new();
    for (key, value) in members {
        let Value::Unsigned(number) = key else {
            continue;
        };
        let label = usize::try_from(number)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| MEMBERS.get(n))
            .map_or_else(|| format!("member {number:#04x}"), |&name| name.to_owned());
        let _ = writeln!(text, "{label}: {}", show(&value));
    }
    Ok(text.trim_end().to_owned())
}

/// A value on one line. Text is escaped: the device chooses it.
fn show(value: &Value<'_>) -> String {
    match value {
        Value::Unsigned(n) => n.to_string(),
        Value::Negative(n) => (-1 - i128::from(*n)).to_string(),
        Value::Bytes(bytes) => hex(bytes),
        Value::Text(text) => text.escape_debug().to_string(),
        Value::Array(items) => items.iter().map(show).collect::<Vec<_>>().join(", "),
        Value::Map(pairs) => {
            let pairs: Vec<String> = pairs
                .iter()
                .map(|(key, value)| format!("{}={}", show(key), show(value)))
                .collect();
            format!("{{{}}}", pairs.join(", "))
        }
        Value::Bool(b) => b.to_string(),
        Value::Other => "(not shown)".to_owned(),
    }
}

/// `§6.6` and the status codes of `§8.2`.
fn meaning(status: u8) -> &'static str {
    match status {
        0x27 => {
            "denied: the touch was refused, or this key does not take a reset over USB. Nothing \
             was erased"
        }
        0x2f => "no touch in time. Nothing was erased",
        0x30 => {
            "not allowed: more than 10 seconds since the key was powered up. Unplug it, plug it \
             in and run the command again"
        }
        _ => "not reset",
    }
}
