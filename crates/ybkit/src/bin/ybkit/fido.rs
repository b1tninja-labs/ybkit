//! `FIDO` over `CTAPHID`: `authenticatorReset`, `authenticatorGetInfo`, the `PIN` (set, change,
//! verify, tries left) through `authenticatorClientPIN` with a `PIN/UV` auth protocol, and the
//! discoverable credentials, listed here (`fido:ctap-2.3§6.4` to `§6.8`). What deletes a
//! credential or enrolls a fingerprint is in [`manage`]; `authenticatorConfig` is in [`config`].

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use ybkit::ctaphid;
use zeroize::Zeroizing;

use crate::admin::{Host, ask, ask_new, confirm};
use crate::cbor::{self, Value};
use crate::crypto::{self, Protocol, Shared};
use crate::device;
use crate::report::hex;

pub mod config;
pub mod manage;
pub mod u2f;

/// The sub-commands of `authenticatorClientPIN` (`§6.5.5`).
const GET_PIN_RETRIES: u64 = 1;
const GET_KEY_AGREEMENT: u64 = 2;
const SET_PIN: u64 = 3;
const CHANGE_PIN: u64 = 4;
const GET_PIN_TOKEN: u64 = 5;
const GET_TOKEN_WITH_PERMISSIONS: u64 = 9;
/// The permissions of a `pinUvAuthToken` (`§6.5.5.7`): `cm`, `be` and `acfg`.
const CREDENTIAL_MANAGEMENT: u64 = 0x04;
const BIO_ENROLLMENT: u64 = 0x08;
const AUTHENTICATOR_CONFIGURATION: u64 = 0x20;
/// The sub-commands of `authenticatorCredentialManagement` (`§6.8`).
const GET_METADATA: u8 = 1;
const RPS_BEGIN: u8 = 2;
const RPS_NEXT: u8 = 3;
const CREDENTIALS_BEGIN: u8 = 4;
const CREDENTIALS_NEXT: u8 = 5;
/// `CTAP2_ERR_NO_CREDENTIALS` (`§8.2`).
const NO_CREDENTIALS: u8 = 0x2e;
/// More relying parties or credentials than this is not believed.
const MOST: u64 = 4096;
/// The `PIN` limits of `§6.5.1`: characters (without `minPINLength`) and bytes.
const SHORTEST_PIN: u64 = 4;
const LONGEST_PIN: usize = 63;
/// The bytes a new `PIN` is padded to with zeros (`§6.5.5.5`).
const PADDED_PIN: usize = 64;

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

/// An opened device and the channel it gave.
struct Key<D> {
    device: D,
    channel: u32,
}

/// An answer: the status byte and the `CBOR` after it.
struct Reply {
    status: u8,
    body: Zeroizing<Vec<u8>>,
}

impl Reply {
    /// The map of a successful answer. `what` names the step.
    fn map(&self, what: &str) -> Result<Value<'_>, String> {
        if self.status != 0 {
            return Err(refused(what, self.status));
        }
        match cbor::parse(&self.body) {
            Ok(value @ Value::Map(_)) => Ok(value),
            Ok(_) => Err(format!("{what}: cannot read the answer: it is not a map")),
            Err(why) => Err(format!("{what}: cannot read the answer: {why}")),
        }
    }
}

fn refused(what: &str, status: u8) -> String {
    format!(
        "{what}: the key answered {status:#04x}: {}",
        meaning_of(status)
    )
}

/// The status codes of `§8.2` that these commands meet.
fn meaning_of(status: u8) -> &'static str {
    match status {
        0x02 => "it does not take this request",
        0x27 => "denied",
        0x28 => "no room left on the key",
        0x2c => "not a valid choice now",
        0x2e => "no such credential",
        0x2f | 0x3a => "no touch or consent in time",
        0x31 => "wrong PIN",
        0x32 => "the PIN is blocked; only a reset, which erases every credential, clears it",
        0x33 => "the authentication was not accepted",
        0x34 => "too many wrong PINs in a row; unplug the key and plug it in again",
        0x35 => "no PIN is set",
        0x37 => "the PIN does not meet the key's policy",
        _ => "not done",
    }
}

impl<D: Read + Write> Key<D> {
    fn open(mut device: D) -> Result<Self, String> {
        let channel = device::open_cbor(&mut device, nonce())?;
        Ok(Self { device, channel })
    }

    /// Send one command with its parameters, once.
    fn call(&mut self, command: u8, parameters: Option<&Value<'_>>) -> Result<Reply, String> {
        let mut request = Zeroizing::new(vec![command]);
        if let Some(parameters) = parameters {
            request.extend(cbor::encode(parameters));
        }
        let mut answer = Zeroizing::new(device::cbor(&mut self.device, self.channel, &request)?);
        if answer.is_empty() {
            return Err("the key sent an empty answer".to_owned());
        }
        let status = answer.remove(0);
        Ok(Reply {
            status,
            body: answer,
        })
    }

    fn client_pin(&mut self, members: Vec<(u64, Value<'_>)>) -> Result<Reply, String> {
        self.call(ctaphid::AUTHENTICATOR_CLIENT_PIN, Some(&map(members)))
    }

    fn get_info(&mut self) -> Result<Reply, String> {
        self.call(ctaphid::AUTHENTICATOR_GET_INFO, None)
    }

    fn features(&mut self) -> Result<Features, String> {
        let reply = self.get_info()?;
        Ok(Features::read(&reply.map("FIDO info")?))
    }

    /// `getPINRetries` (`§6.5.5.2`): the tries left, and whether the key wants a power cycle first.
    /// It takes no try.
    fn retries(&mut self) -> Result<(u64, bool), String> {
        let reply = self.client_pin(vec![(2, Value::Unsigned(GET_PIN_RETRIES))])?;
        let answer = reply.map("reading the PIN tries")?;
        let Some(Value::Unsigned(left)) = answer.member(3) else {
            return Err("reading the PIN tries: the answer has no count".to_owned());
        };
        Ok((*left, answer.member(4) == Some(&Value::Bool(true))))
    }

    /// Show the tries left and refuse when no try is possible.
    fn tries(&mut self, host: &mut impl Host) -> Result<(), String> {
        let (left, power_cycle) = self.retries()?;
        host.say(&format!("FIDO PIN tries left: {left}"));
        if left == 0 {
            return Err("the FIDO PIN is blocked; no PIN was sent".to_owned());
        }
        if power_cycle {
            return Err(
                "the key takes no PIN until it is unplugged and plugged in again; no PIN was sent"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// `getKeyAgreement` and `encapsulate` (`§6.5.5.4`): a fresh platform key and shared secret.
    fn agree(
        &mut self,
        protocol: Protocol,
        host: &mut impl Host,
    ) -> Result<crypto::Encapsulation, String> {
        let reply = self.client_pin(vec![
            (1, Value::Unsigned(protocol.number())),
            (2, Value::Unsigned(GET_KEY_AGREEMENT)),
        ])?;
        let answer = reply.map("key agreement")?;
        let (x, y) = answer
            .member(1)
            .and_then(point)
            .ok_or("key agreement: the key sent no P-256 public key; no PIN was sent")?;
        crypto::encapsulate(protocol, &x, &y, &mut |buffer| host.random(buffer))
    }

    /// The failure of a step that carried a `PIN`, with the tries now left. Nothing is retried.
    fn pin_failed(&mut self, what: &str, status: u8) -> String {
        let text = refused(what, status);
        match status {
            0x31 | 0x32 | 0x34 => match self.retries() {
                Ok((left, _)) => format!("{text}. Tries left: {left}"),
                Err(_) => format!("{text}. Tries left: unknown"),
            },
            _ => text,
        }
    }
}

/// A map with unsigned keys.
fn map(members: Vec<(u64, Value<'_>)>) -> Value<'_> {
    Value::Map(
        members
            .into_iter()
            .map(|(key, value)| (Value::Unsigned(key), value))
            .collect(),
    )
}

/// The x and y of an `EC2` `COSE_Key` on `P-256` (`§6.5.6`, `getPublicKey`).
fn point(key: &Value<'_>) -> Option<([u8; 32], [u8; 32])> {
    // `kty` 2 (`EC2`) and `crv` 1 (`P-256`).
    if key.member(1) != Some(&Value::Unsigned(2))
        || key.lookup(&Value::Negative(0)) != Some(&Value::Unsigned(1))
    {
        return None;
    }
    let coordinate = |label| match key.lookup(&Value::Negative(label)) {
        Some(Value::Bytes(bytes)) => <[u8; 32]>::try_from(*bytes).ok(),
        _ => None,
    };
    Some((coordinate(1)?, coordinate(2)?))
}

/// The platform's key-agreement key, with the `alg` the specification asks for (-25).
fn cose<'a>(x: &'a [u8], y: &'a [u8]) -> Value<'a> {
    Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Unsigned(3), Value::Negative(24)),
        (Value::Negative(0), Value::Unsigned(1)),
        (Value::Negative(1), Value::Bytes(x)),
        (Value::Negative(2), Value::Bytes(y)),
    ])
}

/// What of `authenticatorGetInfo` decides how to go on.
#[allow(clippy::struct_excessive_bools, reason = "each is what getInfo says")]
struct Features {
    /// `clientPin`: absent, or whether a `PIN` is set.
    client_pin: Option<bool>,
    /// `pinUvAuthProtocols`, two before one.
    protocol: Option<Protocol>,
    min_pin: u64,
    force_change: bool,
    /// The command that lists credentials, and whether its token is asked for with permissions.
    listing: Option<(u8, bool)>,
    /// `pinUvAuthToken`: tokens can be asked for with permissions.
    permissions: bool,
    /// `authnrCfg`.
    config: bool,
    /// `authenticatorConfigCommands`, when the key lists them.
    config_commands: Option<Vec<u64>>,
    /// `setMinPINLength`.
    set_min_pin: bool,
    /// `ep`: absent, or whether enterprise attestation is on.
    enterprise: Option<bool>,
    /// `alwaysUv`: absent, or whether it is on.
    always_uv: Option<bool>,
    /// `bioEnroll`: absent, or whether a fingerprint is enrolled.
    bio: Option<bool>,
    /// Whether only the `FIDO_2_1_PRE` form of bio enrollment is offered.
    bio_preview: bool,
    /// The `minPinLength` or `pinComplexityPolicy` extension, without which no `RP ID` is sent.
    min_pin_extension: bool,
    /// `maxRPIDsForSetMinPINLength`.
    max_rp_ids: u64,
}

impl Features {
    fn read(info: &Value<'_>) -> Self {
        let options = info.member(4);
        let option = |name| match options.and_then(|o| o.named(name)) {
            Some(Value::Bool(set)) => Some(*set),
            _ => None,
        };
        let offered = |number| matches!(info.member(6), Some(Value::Array(list)) if list.contains(&Value::Unsigned(number)));
        let protocol = [Protocol::Two, Protocol::One]
            .into_iter()
            .find(|protocol| offered(protocol.number()));
        // The preview command takes a token from `getPinToken`, which has no permissions to ask
        // for.
        let listing = if option("credMgmt") == Some(true) && option("pinUvAuthToken") == Some(true)
        {
            Some((ctaphid::AUTHENTICATOR_CREDENTIAL_MANAGEMENT, true))
        } else if option("credentialMgmtPreview") == Some(true)
            && matches!(info.member(1), Some(Value::Array(list)) if list.contains(&Value::Text("FIDO_2_1_PRE")))
        {
            Some((ctaphid::AUTHENTICATOR_CREDENTIAL_MANAGEMENT_PREVIEW, false))
        } else {
            None
        };
        let listed = |member, name| matches!(info.member(member), Some(Value::Array(list)) if list.contains(&Value::Text(name)));
        Self {
            permissions: option("pinUvAuthToken") == Some(true),
            config: option("authnrCfg") == Some(true),
            config_commands: match info.member(0x1f) {
                Some(Value::Array(list)) => Some(
                    list.iter()
                        .filter_map(|item| match item {
                            Value::Unsigned(n) => Some(*n),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            },
            set_min_pin: option("setMinPINLength") == Some(true),
            enterprise: option("ep"),
            always_uv: option("alwaysUv"),
            bio: option("bioEnroll"),
            bio_preview: option("bioEnroll").is_none()
                && option("userVerificationMgmtPreview").is_some(),
            min_pin_extension: listed(2, "minPinLength") || listed(2, "pinComplexityPolicy"),
            max_rp_ids: match info.member(0x10) {
                Some(Value::Unsigned(n)) => *n,
                _ => 0,
            },
            client_pin: option("clientPin"),
            protocol,
            min_pin: match info.member(0x0d) {
                Some(Value::Unsigned(n)) => *n,
                _ => SHORTEST_PIN,
            },
            force_change: info.member(0x0c) == Some(&Value::Bool(true)),
            listing,
        }
    }
}

/// `§6.5.1`. Only printable `ASCII` is taken: the specification wants Unicode normalization form C,
/// which `ybkit` cannot make, and other text could count as a wrong `PIN`.
fn check_pin(typed: &str, shortest: u64) -> Result<(), String> {
    if !typed.bytes().all(|byte| (0x20..0x7f).contains(&byte))
        || u64::try_from(typed.len()).unwrap_or(u64::MAX) < shortest
        || typed.len() > LONGEST_PIN
    {
        return Err(format!(
            "a FIDO PIN here is {shortest} to {LONGEST_PIN} printable ASCII characters; no PIN was \
             sent"
        ));
    }
    Ok(())
}

/// `LEFT(SHA-256(pin), 16)`.
fn pin_hash(pin: &str) -> Zeroizing<[u8; 16]> {
    let mut left = Zeroizing::new([0; 16]);
    left.copy_from_slice(&crypto::sha256(pin.as_bytes())[..16]);
    left
}

/// `paddedPin`: the `PIN` and zeros up to 64 bytes.
fn padded(pin: &str) -> Zeroizing<[u8; PADDED_PIN]> {
    let mut field = Zeroizing::new([0; PADDED_PIN]);
    field[..pin.len()].copy_from_slice(pin.as_bytes());
    field
}

fn encrypt(shared: &Shared, plaintext: &[u8], host: &mut impl Host) -> Result<Vec<u8>, String> {
    shared.encrypt(plaintext, &mut |buffer| host.random(buffer))
}

/// Set the `PIN` when none is set (`§6.5.5.5`), change it when one is (`§6.5.5.6`).
pub fn change_pin(path: &str, name: &str, host: &mut impl Host) -> Result<String, String> {
    let mut key = Key::open(host.open_hid(path)?)?;
    let reply = key.get_info()?;
    let features = Features::read(&reply.map("FIDO info")?);
    let Some(set) = features.client_pin else {
        return Err("this key takes no FIDO PIN; no PIN was asked for".to_owned());
    };
    let protocol = features
        .protocol
        .ok_or("the key offers no PIN/UV auth protocol ybkit knows; no PIN was asked for")?;
    let shortest = features.min_pin.max(SHORTEST_PIN);
    let current = if set {
        key.tries(host)?;
        let typed = ask(host, "Current FIDO PIN")?;
        check_pin(&typed, SHORTEST_PIN)?;
        Some(typed)
    } else {
        confirm(
            host,
            "SET-FIDO-PIN",
            &format!(
                "This sets the first FIDO PIN on: {name}. Only a reset, which erases every \
                 credential, removes it, and too many wrong PINs block it until such a reset."
            ),
        )
        .map_err(|_| "not confirmed; no PIN was sent and nothing was changed".to_owned())?;
        None
    };
    let new = ask_new(host, "FIDO PIN", |typed| check_pin(typed, shortest))?;
    if features.force_change && current.as_deref() == Some(&*new) {
        return Err("the key wants a different PIN; nothing was sent".to_owned());
    }
    let agreed = key.agree(protocol, host)?;
    let (shared, mine) = (&agreed.shared, cose(&agreed.x, &agreed.y));
    let number = Value::Unsigned(protocol.number());
    let reply = if let Some(current) = current {
        let hash_enc = encrypt(shared, pin_hash(&current).as_slice(), host)?;
        let new_enc = encrypt(shared, padded(&new).as_slice(), host)?;
        let proof = shared.authenticate(&[new_enc.as_slice(), &hash_enc].concat());
        key.client_pin(vec![
            (1, number),
            (2, Value::Unsigned(CHANGE_PIN)),
            (3, mine),
            (4, Value::Bytes(&proof)),
            (5, Value::Bytes(&new_enc)),
            (6, Value::Bytes(&hash_enc)),
        ])
    } else {
        let new_enc = encrypt(shared, padded(&new).as_slice(), host)?;
        let proof = shared.authenticate(&new_enc);
        key.client_pin(vec![
            (1, number),
            (2, Value::Unsigned(SET_PIN)),
            (3, mine),
            (4, Value::Bytes(&proof)),
            (5, Value::Bytes(&new_enc)),
        ])
    }
    .map_err(|error| {
        format!("{error}. Whether the PIN was changed is unknown; it is not sent again")
    })?;
    match reply.status {
        0x00 => Ok(format!(
            "the FIDO PIN is {}",
            if set { "changed" } else { "set" }
        )),
        status => Err(key.pin_failed(if set { "change PIN" } else { "set PIN" }, status)),
    }
}

/// A `pinUvAuthToken` (`§6.5.5.7.1`, `§6.5.5.7.2`): with the `permission` named, or from
/// `getPinToken` when there is none to name. This takes a `PIN` try.
fn token<D: Read + Write>(
    key: &mut Key<D>,
    protocol: Protocol,
    permission: Option<u64>,
    pin: &str,
    host: &mut impl Host,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let agreed = key.agree(protocol, host)?;
    let hash_enc = encrypt(&agreed.shared, pin_hash(pin).as_slice(), host)?;
    let sub = if permission.is_some() {
        GET_TOKEN_WITH_PERMISSIONS
    } else {
        GET_PIN_TOKEN
    };
    let mut members = vec![
        (1, Value::Unsigned(protocol.number())),
        (2, Value::Unsigned(sub)),
        (3, cose(&agreed.x, &agreed.y)),
        (6, Value::Bytes(&hash_enc)),
    ];
    members.extend(permission.map(|wanted| (9, Value::Unsigned(wanted))));
    let reply = key.client_pin(members).map_err(|error| {
        format!("{error}. Whether a PIN try was used is unknown; it is not sent again")
    })?;
    if reply.status != 0 {
        return Err(key.pin_failed("verify PIN", reply.status));
    }
    let answer = reply.map("verify PIN")?;
    let Some(Value::Bytes(encrypted)) = answer.member(2) else {
        return Err("verify PIN: the answer has no token".to_owned());
    };
    let token = agreed.shared.decrypt(encrypted)?;
    let right = match protocol {
        Protocol::One => matches!(token.len(), 16 | 32),
        Protocol::Two => token.len() == 32,
    };
    if !right {
        return Err("verify PIN: the token has the wrong length".to_owned());
    }
    Ok(token)
}

/// What must hold before a `PIN` is asked for: one is set, no change is wanted first, and there is
/// a protocol to send it with. `what` names the command.
fn usable_pin(features: &Features, what: &str) -> Result<Protocol, String> {
    if features.client_pin != Some(true) {
        return Err(format!(
            "{what} needs a FIDO PIN, and none is set (`fido access change-pin`)"
        ));
    }
    if features.force_change {
        return Err(
            "the key wants its PIN changed first (`fido access change-pin`); no PIN was asked for"
                .to_owned(),
        );
    }
    features.protocol.ok_or_else(|| {
        "the key offers no PIN/UV auth protocol ybkit knows; no PIN was asked for".to_owned()
    })
}

/// Show the tries left, ask for the `PIN` and get a token with it, once.
fn authorize<D: Read + Write>(
    key: &mut Key<D>,
    protocol: Protocol,
    permission: Option<u64>,
    host: &mut impl Host,
) -> Result<Zeroizing<Vec<u8>>, String> {
    key.tries(host)?;
    let pin = ask(host, "FIDO PIN")?;
    check_pin(&pin, SHORTEST_PIN)?;
    token(key, protocol, permission, &pin, host)
}

/// Open the device and read `authenticatorGetInfo`.
fn ready<H: Host>(path: &str, host: &mut H) -> Result<(Key<H::Hid>, Features), String> {
    let mut key = Key::open(host.open_hid(path)?)?;
    let features = key.features()?;
    Ok((key, features))
}

/// Send the `PIN` once to see that it is right. Nothing is changed: the token is dropped.
pub fn verify_pin(path: &str, host: &mut impl Host) -> Result<String, String> {
    let (mut key, features) = ready(path, host)?;
    let protocol = usable_pin(&features, "verifying the PIN")?;
    authorize(&mut key, protocol, None, host)?;
    Ok("the FIDO PIN is right".to_owned())
}

/// Credential management with a token: each sub-command that begins something is authenticated.
struct Management<D> {
    key: Key<D>,
    command: u8,
    protocol: Protocol,
    token: Zeroizing<Vec<u8>>,
}

impl<D: Read + Write> Management<D> {
    /// An authenticated sub-command (`§6.8.2` to `§6.8.4`).
    fn begin(&mut self, sub: u8, parameters: Option<Value<'_>>) -> Result<Reply, String> {
        let mut message = vec![sub];
        if let Some(parameters) = &parameters {
            message.extend(cbor::encode(parameters));
        }
        let proof = self.protocol.authenticate(&self.token, &message);
        let mut members = vec![(1, Value::Unsigned(sub.into()))];
        members.extend(parameters.map(|p| (2, p)));
        members.push((3, Value::Unsigned(self.protocol.number())));
        members.push((4, Value::Bytes(&proof)));
        self.key.call(self.command, Some(&map(members)))
    }

    /// The next item of what was begun; the sub-command goes alone.
    fn next(&mut self, sub: u8) -> Result<Reply, String> {
        let members = vec![(1, Value::Unsigned(sub.into()))];
        self.key.call(self.command, Some(&map(members)))
    }
}

/// The total an enumeration announces, when it is one to believe.
fn total(answer: &Value<'_>, member: u64, what: &str) -> Result<u64, String> {
    match answer.member(member) {
        Some(Value::Unsigned(n)) if (1..=MOST).contains(n) => Ok(*n),
        _ => Err(format!("{what}: the answer gives no believable total")),
    }
}

/// A relying party: how it is shown, and its hash.
fn party(answer: &Value<'_>) -> Result<(String, Vec<u8>), String> {
    let Some(Value::Bytes(hash)) = answer.member(4) else {
        return Err("listing relying parties: an entry has no hash".to_owned());
    };
    let shown = match answer.member(3).and_then(|rp| rp.named("id")) {
        Some(Value::Text(id)) => id.escape_debug().to_string(),
        _ => format!("(no id; hash {})", hex(hash)),
    };
    Ok((shown, hash.to_vec()))
}

/// One credential: its id and how it is shown. The device chooses every text, so each is escaped.
struct Credential {
    id: Option<Vec<u8>>,
    line: String,
}

fn credential(rp: &str, answer: &Value<'_>) -> Result<Credential, String> {
    let user = answer
        .member(6)
        .ok_or("listing credentials: an entry has no user")?;
    let text = |name| match user.named(name) {
        Some(Value::Text(text)) => text.escape_debug().to_string(),
        _ => String::new(),
    };
    let bytes = |value: Option<&Value<'_>>| match value {
        Some(Value::Bytes(bytes)) => hex(bytes),
        _ => "not given".to_owned(),
    };
    let id = answer.member(7).and_then(|id| id.named("id"));
    Ok(Credential {
        line: format!(
            "{rp}  user: {}  display name: {}  user id: {}  credential id: {}",
            text("name"),
            text("displayName"),
            bytes(user.named("id")),
            bytes(id),
        ),
        id: match id {
            Some(Value::Bytes(id)) => Some(id.to_vec()),
            _ => None,
        },
    })
}

impl<D: Read + Write> Management<D> {
    /// Every relying party. All are read before any credential: each enumeration is stateful.
    fn parties(&mut self) -> Result<Vec<(String, Vec<u8>)>, String> {
        let what = "listing relying parties";
        let reply = self.begin(RPS_BEGIN, None)?;
        if reply.status == NO_CREDENTIALS {
            return Ok(Vec::new());
        }
        let answer = reply.map(what)?;
        let count = total(&answer, 5, what)?;
        let mut all = vec![party(&answer)?];
        for _ in 1..count {
            let reply = self.next(RPS_NEXT)?;
            all.push(party(&reply.map(what)?)?);
        }
        Ok(all)
    }

    /// The credentials of one relying party.
    fn credentials(&mut self, rp: &str, hash: &[u8]) -> Result<Vec<Credential>, String> {
        let what = "listing credentials";
        let parameters = map(vec![(1, Value::Bytes(hash))]);
        let reply = self.begin(CREDENTIALS_BEGIN, Some(parameters))?;
        if reply.status == NO_CREDENTIALS {
            return Ok(Vec::new());
        }
        let answer = reply.map(what)?;
        let count = total(&answer, 9, what)?;
        let mut all = vec![credential(rp, &answer)?];
        for _ in 1..count {
            let reply = self.next(CREDENTIALS_NEXT)?;
            all.push(credential(rp, &reply.map(what)?)?);
        }
        Ok(all)
    }
}

/// List the discoverable credentials. Nothing is changed; the `PIN` is sent once.
pub fn credentials(path: &str, host: &mut impl Host) -> Result<String, String> {
    let (mut key, features) = ready(path, host)?;
    let (command, with_permissions) = features
        .listing
        .ok_or("this key does not list its credentials; no PIN was asked for")?;
    let protocol = usable_pin(&features, "listing credentials")?;
    let permission = with_permissions.then_some(CREDENTIAL_MANAGEMENT);
    let token = authorize(&mut key, protocol, permission, host)?;
    let mut management = Management {
        key,
        command,
        protocol,
        token,
    };
    let reply = management.begin(GET_METADATA, None)?;
    let metadata = reply.map("credential count")?;
    let (Some(Value::Unsigned(existing)), Some(Value::Unsigned(room))) =
        (metadata.member(1), metadata.member(2))
    else {
        return Err("credential count: the answer has no counts".to_owned());
    };
    let mut lines = vec![format!(
        "discoverable credentials: {existing} (room for about {room} more)"
    )];
    if *existing > 0 {
        for (rp, hash) in management.parties()? {
            let found = management.credentials(&rp, &hash)?;
            lines.extend(found.into_iter().map(|credential| credential.line));
        }
    }
    Ok(lines.join("\n"))
}

/// What `authenticatorGetInfo` says about the device at `path`, and the `PIN` tries left when a
/// `PIN` is set. No `PIN` is sent.
pub fn info(path: &str, host: &mut impl Host) -> Result<String, String> {
    let mut key = Key::open(host.open_hid(path)?)?;
    let reply = key.get_info()?;
    let answer = reply.map("FIDO info")?;
    let mut text = describe(&answer)?;
    if Features::read(&answer).client_pin == Some(true) {
        let _ = match key.retries() {
            Ok((left, false)) => write!(text, "\nPIN tries left: {left}"),
            Ok((left, true)) => write!(
                text,
                "\nPIN tries left: {left} (unplug the key before the next PIN)"
            ),
            Err(why) => write!(text, "\nPIN tries left: not reported ({why})"),
        };
    }
    Ok(text)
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
fn describe(answer: &Value<'_>) -> Result<String, String> {
    let Value::Map(members) = answer else {
        return Err("FIDO info: cannot read the answer: it is not a map".to_owned());
    };
    let mut text = String::new();
    for (key, value) in members {
        let &Value::Unsigned(number) = key else {
            continue;
        };
        let label = usize::try_from(number)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| MEMBERS.get(n))
            .map_or_else(|| format!("member {number:#04x}"), |&name| name.to_owned());
        let _ = writeln!(text, "{label}: {}", show(value));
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
