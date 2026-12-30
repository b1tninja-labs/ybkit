//! The three keys of the `OpenPGP` application: generate one, show one, and export the public key
//! with the signatures `gpg` needs to import it. Section numbers are those of
//! `gnupg:openpgp-card`; the parsers, fingerprints and signature packets are `gpgkit`'s
//! (`RFC 9580`).

use std::fmt::Write as _;

use gpgkit::{
    AlgorithmAttributes, AlgorithmInformation, ApplicationId, ApplicationRelatedData, Command,
    DataObject, EcUse, EcdhKdf, Encoding, HashAlgorithm, KeyFlags, KeyMaterial, KeyRef, KeyStatus,
    KeyVersion, OpenPgpCurve, Password, PublicKey, PublicKeyPacket, SecuritySupport,
    SignatureDraft, SymmetricAlgorithm, TransferLimits, armor_public_key, public_key_block,
};

use super::{
    Slot, application_data, ask_admin, fetch, frames, parse_application, put, ready, verify,
    verify_admin, write,
};
use crate::admin::{Host, ask, confirm};
use crate::date::utc;
use crate::openpgp::{Which, algorithm, read, select_application};
use crate::pcsc::Transmit;
use crate::piv_manage::{certs, x509};
use crate::report::hex;

/// The bit of the extended capabilities that says `C1` to `C3` can be written (`§4.4.3.7`).
const ATTRIBUTES_CHANGEABLE: u8 = 0x04;
/// `EdDSALegacy` (`RFC 9580` §9.1), which `gnupg:openpgp-card` does not describe;
/// `yubico:openpgp-enhancements` sets an `ed25519` key with it.
const EDDSA_LEGACY: u8 = 22;
/// The longest user ID taken, in bytes: a limit of `ybkit`'s own.
const LONGEST_USER_ID: usize = 1024;

/// The algorithm a command line asks a new key to have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Rsa(u16),
    Curve(OpenPgpCurve),
}

/// The words of `--algorithm` for the curves, which are also how one is shown.
const CURVES: [(&str, OpenPgpCurve); 8] = [
    ("nistp256", OpenPgpCurve::NistP256),
    ("nistp384", OpenPgpCurve::NistP384),
    ("nistp521", OpenPgpCurve::NistP521),
    ("brainpoolP256r1", OpenPgpCurve::BrainpoolP256r1),
    ("brainpoolP384r1", OpenPgpCurve::BrainpoolP384r1),
    ("brainpoolP512r1", OpenPgpCurve::BrainpoolP512r1),
    ("ed25519", OpenPgpCurve::Ed25519Legacy),
    ("cv25519", OpenPgpCurve::Curve25519Legacy),
];

/// The name of a curve, by its object identifier.
pub fn curve_name(oid: &[u8]) -> Option<&'static str> {
    CURVES
        .iter()
        .find(|(_, curve)| curve.oid() == oid)
        .map(|&(name, _)| name)
}

impl Algorithm {
    pub fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "rsa2048" => Self::Rsa(2048),
            "rsa3072" => Self::Rsa(3072),
            "rsa4096" => Self::Rsa(4096),
            _ => Self::Curve(CURVES.iter().find(|(name, _)| *name == word)?.1),
        })
    }

    fn name(self) -> String {
        match self {
            Self::Rsa(bits) => format!("rsa{bits}"),
            Self::Curve(curve) => curve_name(curve.oid()).unwrap_or("curve").to_owned(),
        }
    }

    /// Why a key of this algorithm cannot be in the slot of `key`.
    fn refused(self, key: KeyRef) -> Option<&'static str> {
        match (self, key) {
            (Self::Curve(OpenPgpCurve::Ed25519Legacy), KeyRef::Decryption) => {
                Some("ed25519 only signs: a decryption key is cv25519 there")
            }
            (
                Self::Curve(OpenPgpCurve::Curve25519Legacy),
                KeyRef::Signature | KeyRef::Authentication,
            ) => Some("cv25519 only decrypts: a signing or authentication key is ed25519 there"),
            _ => None,
        }
    }

    /// Whether these attributes, in the slot of `key`, are the ones asked for.
    fn matches(self, key: KeyRef, attributes: &AlgorithmAttributes<'_>) -> bool {
        match (self, *attributes) {
            (Self::Rsa(bits), AlgorithmAttributes::Rsa { modulus_bits, .. }) => {
                bits == modulus_bits
            }
            (Self::Curve(OpenPgpCurve::Ed25519Legacy), AlgorithmAttributes::Other { id, rest }) => {
                id == EDDSA_LEGACY
                    && rest.strip_suffix(&[0xff]).unwrap_or(rest)
                        == OpenPgpCurve::Ed25519Legacy.oid()
            }
            (Self::Curve(curve), AlgorithmAttributes::Ec { usage, oid, .. }) => {
                let wanted = if key == KeyRef::Decryption {
                    EcUse::Ecdh
                } else {
                    EcUse::Ecdsa
                };
                curve != OpenPgpCurve::Ed25519Legacy && usage == wanted && oid == curve.oid()
            }
            _ => false,
        }
    }
}

const fn slot_name(key: KeyRef) -> &'static str {
    Slot::Key(key).name()
}

fn status_text(status: Option<KeyStatus>) -> &'static str {
    match status {
        Some(KeyStatus::NotPresent) => "not present",
        Some(KeyStatus::Generated) => "generated on the card",
        Some(KeyStatus::Imported) => "imported",
        Some(KeyStatus::Other(_)) => "unknown value",
        None => "not reported",
    }
}

/// What `6E` says of one slot, and of which card. Two reads that give the same are of the same
/// card, unchanged.
#[derive(PartialEq, Eq)]
struct State {
    card: Option<ApplicationId>,
    status: Option<KeyStatus>,
    fingerprint: Option<[u8; 20]>,
    time: Option<u32>,
    attributes: Vec<u8>,
}

impl State {
    fn of(data: &ApplicationRelatedData<'_>, key: KeyRef) -> Result<Self, String> {
        Ok(Self {
            card: data.application_id,
            status: data.key_information.as_ref().and_then(|k| k.status(key)),
            fingerprint: data.fingerprints.and_then(|prints| *prints.get(key)),
            time: data.generation_times.and_then(|times| *times.get(key)),
            attributes: data
                .algorithms
                .get(key)
                .ok_or("this card reports no algorithm for that key; no PIN was sent")?
                .encode(),
        })
    }

    /// Whether there is a key, or `None` when the card does not say.
    fn present(&self) -> Option<bool> {
        match self.status {
            Some(KeyStatus::NotPresent) => Some(false),
            Some(_) => Some(true),
            None => self.fingerprint.map(|_| true),
        }
    }
}

/// The attributes to write before generating, or `None` when the slot already has them. A card's
/// own entry of the algorithm information (`FA`, `§4.4.3.11`) is copied as it is.
fn new_attributes(
    card: &mut dyn Transmit,
    key: KeyRef,
    wanted: Algorithm,
    state: &State,
    flags: u8,
) -> Result<Option<Vec<u8>>, String> {
    let current = AlgorithmAttributes::parse(key, &state.attributes)
        .map_err(|error| format!("reading the algorithm of the key: {error}; no PIN was sent"))?;
    if wanted.matches(key, &current) {
        return Ok(None);
    }
    if flags & ATTRIBUTES_CHANGEABLE == 0 {
        return Err(format!(
            "this card does not say a key's algorithm can be changed, and the {} slot is {}; no \
             PIN was sent",
            slot_name(key),
            algorithm(&current)
        ));
    }
    let (data, answer) = read(card, DataObject::AlgorithmInformation)?;
    if answer != gpgkit::Status::Success {
        return Err(format!(
            "reading the algorithm information: the card answered {:04X}; no PIN was sent",
            answer.word()
        ));
    }
    let information = AlgorithmInformation::parse(&data)
        .map_err(|error| format!("reading the algorithm information: {error}; no PIN was sent"))?;
    let offered = information.entries.iter().filter(|(slot, _)| *slot == key);
    if let Some((_, found)) = offered
        .clone()
        .find(|(_, attributes)| wanted.matches(key, attributes))
    {
        return Ok(Some(found.encode()));
    }
    let list: Vec<String> = offered
        .map(|(_, attributes)| algorithm(attributes))
        .collect();
    Err(format!(
        "this card does not offer {} for the {} key; it offers: {}. No PIN was sent",
        wanted.name(),
        slot_name(key),
        if list.is_empty() {
            "nothing".to_owned()
        } else {
            list.join(", ")
        }
    ))
}

/// The read of the public key of a slot (`§7.2.14`, `P1` `81`): the attributes are those of `6E`.
fn read_public_key(card: &mut dyn Transmit, key: KeyRef) -> Result<(Vec<u8>, u16), String> {
    let request = Command::read_public_key(key)
        .encode(Encoding::Short)
        .map_err(|error| error.to_string())?;
    fetch(card, request, "read public key")
}

/// The key as `OpenPGP` material, from the card's answer and the attributes of its slot. An `ECDH`
/// key gets the derivation parameters `RFC 9580` §11.5.1 gives for its curve.
fn material(key: KeyRef, attributes: &[u8], answer: &[u8]) -> Result<KeyMaterial, String> {
    let attributes = AlgorithmAttributes::parse(key, attributes)
        .map_err(|error| format!("reading the algorithm of the key: {error}"))?;
    let public = PublicKey::parse(answer)
        .and_then(|public| public.check(&attributes).map(|()| public))
        .map_err(|error| format!("reading the public key: {error}"))?;
    let oid = match attributes {
        AlgorithmAttributes::Ec { oid, .. } => Some(oid),
        _ => None,
    };
    let kdf = oid
        .and_then(OpenPgpCurve::from_oid)
        .and_then(EcdhKdf::for_curve);
    KeyMaterial::from_card(&public, &attributes, kdf)
        .map_err(|error| format!("reading the public key: {error}"))
}

/// The packet whose fingerprint the card holds for this key. The card keeps no `ECDH` derivation
/// parameters and another program may have chosen others than the recommended ones, so each is
/// tried against the card's fingerprint.
fn matching(
    material: &KeyMaterial,
    created: u32,
    fingerprint: [u8; 20],
) -> Option<PublicKeyPacket> {
    let packet = |material| PublicKeyPacket {
        version: KeyVersion::V4,
        created,
        material,
    };
    let mut candidates = vec![packet(material.clone())];
    if let KeyMaterial::Ecdh { curve, point, .. } = material {
        for hash in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
        ] {
            for cipher in [
                SymmetricAlgorithm::Aes128,
                SymmetricAlgorithm::Aes192,
                SymmetricAlgorithm::Aes256,
            ] {
                candidates.push(packet(KeyMaterial::Ecdh {
                    curve: *curve,
                    point: point.clone(),
                    kdf: EcdhKdf { hash, cipher },
                }));
            }
        }
    }
    candidates.into_iter().find(|candidate| {
        candidate
            .fingerprint()
            .ok()
            .and_then(|f| f.for_card())
            .is_some_and(|f| f == fingerprint)
    })
}

fn upper(bytes: &[u8]) -> String {
    hex(bytes).to_ascii_uppercase()
}

/// `openpgp keys generate`: reads first, so that what is there is said before the word is asked
/// for, then the admin `PIN`, then `PUT DATA` of the attributes if they differ, `GENERATE`
/// (`§7.2.14`), and `PUT DATA` of the fingerprint and the generation time, which the card does not
/// set.
pub fn generate(
    key: KeyRef,
    wanted: Algorithm,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    if let Some(why) = wanted.refused(key) {
        return Err(format!("{why}; nothing was sent"));
    }
    let name = slot_name(key);
    let created = u32::try_from(host.now())
        .map_err(|_| "the clock is past what a key can record; nothing was sent")?;
    let mut found = None;
    let mut there = String::new();
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let bytes = application_data(card)?;
        let data = parse_application(&bytes)?;
        let state = State::of(&data, key)?;
        let flags = data.capabilities.map_or(0, |c| c.flags);
        new_attributes(card, key, wanted, &state, flags)?;
        there = match state.present() {
            Some(false) => format!("There is NO {name} key there now"),
            Some(true) => format!(
                "A {name} key IS there now ({}, {}, fingerprint {}); it will be LOST",
                AlgorithmAttributes::parse(key, &state.attributes)
                    .map_or_else(|_| "unknown".to_owned(), |a| algorithm(&a)),
                status_text(state.status),
                state
                    .fingerprint
                    .map_or_else(|| "none".to_owned(), |f| upper(&f))
            ),
            None => format!("The card does not say whether a {name} key is there now"),
        };
        if let Some(status) = data.password_status {
            let _ = write!(there, "\nadmin PIN tries left: {}", status.admin_tries);
        }
        found = Some(state);
        Ok(String::new())
    })?;
    let found = found.ok_or("the card was not read; nothing was sent")?;
    let extra = match key {
        KeyRef::Signature => "The signature counter goes back to zero",
        KeyRef::Decryption => "What was encrypted to the old key can then NEVER be decrypted",
        KeyRef::Authentication => "Logins that use the old key will stop working",
    };
    confirm(
        host,
        &format!("GENERATE-{}-KEY", name.to_ascii_uppercase()),
        &format!(
            "This makes a new {name} key ({}) on: {reader}\nIt overwrites whatever that slot \
             holds, for good: a private key cannot be read out or brought back\n{there}\n{extra}",
            wanted.name()
        ),
    )?;
    let admin = ask_admin(host)?;
    host.say("generating; an RSA key can take a long time, so leave the key plugged in");
    host.with_card(reader, &mut |card| {
        write_new_key(card, key, wanted, &found, created, &admin)
    })
}

/// The session of [`generate`] that writes, after the card is seen to be as it was.
fn write_new_key(
    card: &mut dyn Transmit,
    key: KeyRef,
    wanted: Algorithm,
    found: &State,
    created: u32,
    admin: &str,
) -> Result<String, String> {
    let name = slot_name(key);
    select_application(card)?;
    let bytes = application_data(card)?;
    let data = parse_application(&bytes)?;
    if State::of(&data, key)? != *found {
        return Err(
            "the card or the key slot changed since it was read; no PIN was sent".to_owned(),
        );
    }
    let flags = data.capabilities.map_or(0, |c| c.flags);
    let change = new_attributes(card, key, wanted, found, flags)?;
    let object = match key {
        KeyRef::Signature => DataObject::AlgorithmAttributesSignature,
        KeyRef::Decryption => DataObject::AlgorithmAttributesDecryption,
        KeyRef::Authentication => DataObject::AlgorithmAttributesAuthentication,
    };
    let attributes = change.clone().unwrap_or_else(|| found.attributes.clone());
    let change = change
        .map(|value| frames(&put(object, &value)?, &TransferLimits::default()))
        .transpose()?;
    let request = Command::generate_key(key)
        .encode(Encoding::Short)
        .map_err(|error| error.to_string())?;
    verify_admin(card, admin)?;
    let mut lost = String::new();
    if let Some(change) = &change {
        write(card, change, "set the key's algorithm")?;
        // `§4.4.3.9`: a key that no longer matches its attributes may be deleted.
        lost = format!(
            ". The algorithm of the {name} slot was already changed, so a key that was there \
             may be gone"
        );
    }
    let (answer, word) =
        fetch(card, request, "generate").map_err(|error| format!("{error}{lost}"))?;
    if word != 0x9000 {
        return Err(format!("generate: the card answered {word:04X}{lost}"));
    }
    let new = |error: String| {
        format!(
            "{error}. A new {name} key WAS generated, but its fingerprint and generation time \
             are not (both) recorded on the card, so gpg will not use it as it is"
        )
    };
    let packet = PublicKeyPacket {
        version: KeyVersion::V4,
        created,
        material: material(key, &attributes, &answer).map_err(new)?,
    };
    let fingerprint = packet
        .fingerprint()
        .map_err(|error| new(error.to_string()))?;
    let print =
        Command::put_fingerprint(key, &fingerprint).map_err(|error| new(error.to_string()))?;
    let time = Command::put_generation_time(key, created);
    for (command, what) in [
        (print, "write the fingerprint"),
        (time, "write the generation time"),
    ] {
        let command = frames(&command, &TransferLimits::default()).map_err(new)?;
        write(card, &command, what).map_err(new)?;
    }
    Ok(format!(
        "the {name} key is generated ({})\nfingerprint: {fingerprint}\ngenerated: {}\n\
         A certificate already stored for that slot is not for this key",
        wanted.name(),
        utc(u64::from(created))
    ))
}

/// `openpgp keys info sig|dec|aut`: what the card says of one key, and its public key. No `PIN`.
pub fn info(key: KeyRef, reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        select_application(card)?;
        let bytes = application_data(card)?;
        let data = parse_application(&bytes)?;
        let state = State::of(&data, key)?;
        let attributes = AlgorithmAttributes::parse(key, &state.attributes)
            .map_err(|error| format!("reading the algorithm of the key: {error}"))?;
        let mut text = format!(
            "{} key:\n  status: {}\n  algorithm: {}",
            slot_name(key),
            status_text(state.status),
            algorithm(&attributes)
        );
        let _ = write!(
            text,
            "\n  fingerprint: {}",
            state
                .fingerprint
                .map_or_else(|| "none".to_owned(), |f| upper(&f))
        );
        let _ = write!(
            text,
            "\n  generated: {}",
            state
                .time
                .map_or_else(|| "not specified".to_owned(), |t| utc(u64::from(t)))
        );
        let touch = data
            .user_interaction
            .get(key)
            .map_or("not reported", |flag| crate::openpgp::touch(flag.policy));
        let _ = write!(text, "\n  touch: {touch}");
        if key == KeyRef::Signature {
            let count = signature_count(card)?;
            let _ = write!(text, "\n  signatures made: {count}");
        }
        if state.present() == Some(false) {
            return Ok(text);
        }
        let (answer, word) = read_public_key(card, key)?;
        if word != 0x9000 {
            let _ = write!(
                text,
                "\n  public key: not read (the card answered {word:04X})"
            );
            return Ok(text);
        }
        let material = material(key, &state.attributes, &answer)?;
        match &material {
            KeyMaterial::Rsa { n, e } => {
                let _ = write!(text, "\n  modulus: {}\n  exponent: {}", upper(n), upper(e));
            }
            KeyMaterial::Ecdsa { point, .. }
            | KeyMaterial::Ecdh { point, .. }
            | KeyMaterial::EddsaLegacy { point } => {
                let _ = write!(text, "\n  public point: {}", upper(point));
            }
            _ => {}
        }
        if let (Some(print), Some(time)) = (state.fingerprint, state.time) {
            let matches = matching(&material, time, print).is_some();
            let _ = write!(
                text,
                "\n  fingerprint is that of this public key and time: {}",
                if matches { "yes" } else { "NO" }
            );
        }
        Ok(text)
    })
}

/// The digital signature counter in the security support template (`7A`, `§4.4.1`), or why it was
/// not read.
pub fn signature_count(card: &mut dyn Transmit) -> Result<String, String> {
    let (data, answer) = read(card, DataObject::SecuritySupportTemplate)?;
    Ok(if answer == gpgkit::Status::Success {
        SecuritySupport::parse(&data).map_or_else(
            |error| format!("not understood ({error})"),
            |support| support.signature_count.to_string(),
        )
    } else {
        format!("not read (the card answered {:04X})", answer.word())
    })
}

/// A key of the card ready to go into the public key block, or `None` for an empty slot.
fn exported(
    card: &mut dyn Transmit,
    data: &ApplicationRelatedData<'_>,
    key: KeyRef,
) -> Result<Option<PublicKeyPacket>, String> {
    let name = slot_name(key);
    let state = State::of(data, key)?;
    if state.present() != Some(true) {
        return Ok(None);
    }
    let (Some(print), Some(time)) = (state.fingerprint, state.time) else {
        return Err(format!(
            "the card holds no fingerprint or no generation time for the {name} key, and without \
             both its public key is not the one gpg knows; no PIN was sent"
        ));
    };
    let (answer, word) = read_public_key(card, key)?;
    if word != 0x9000 {
        return Err(format!(
            "read public key ({name}): the card answered {word:04X}; no PIN was sent"
        ));
    }
    let material = material(key, &state.attributes, &answer)
        .map_err(|error| format!("{name} key: {error}; no PIN was sent"))?;
    matching(&material, time, print).map(Some).ok_or_else(|| {
        format!(
            "the card's fingerprint of the {name} key is not that of its public key and \
             generation time; no PIN was sent"
        )
    })
}

/// Whether the card's signature is the key's own, or `None` for a curve no verifier here knows.
fn signature_verifies(
    material: &KeyMaterial,
    draft: &SignatureDraft,
    signature: &[u8],
) -> Option<bool> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    match material {
        KeyMaterial::Rsa { n, e } => {
            let start = n.iter().take_while(|&&byte| byte == 0).count();
            let length = n.len() - start;
            let input = draft.card_input();
            // `RFC 8017` §9.2: `00 01`, at least eight `FF`, `00`, then the `DigestInfo`.
            let Some(at) = length.checked_sub(input.len()).filter(|&at| at >= 11) else {
                return Some(false);
            };
            let mut block = vec![0xff; length];
            block[0] = 0;
            block[1] = 1;
            block[at - 1] = 0;
            block[at..].copy_from_slice(&input);
            let key = x509::tlv(
                u32::from(x509::SEQUENCE),
                &[&x509::integer(n), &x509::integer(e)],
            );
            certs::rsa_verifies(&key, signature, &block)
        }
        KeyMaterial::Ecdsa {
            curve: OpenPgpCurve::NistP256,
            point,
        } => Some(
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .and_then(|key| {
                    key.verify_prehash(
                        draft.digest(),
                        &p256::ecdsa::Signature::from_slice(signature)?,
                    )
                })
                .is_ok(),
        ),
        KeyMaterial::Ecdsa {
            curve: OpenPgpCurve::NistP384,
            point,
        } => Some(
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .and_then(|key| {
                    key.verify_prehash(
                        draft.digest(),
                        &p384::ecdsa::Signature::from_slice(signature)?,
                    )
                })
                .is_ok(),
        ),
        _ => None,
    }
}

/// Have the signature key make each signature, and give the packets and whether they could be
/// checked against `primary`. `PW1` `81` is verified before the first, and before each further one
/// unless the card says it stays good.
fn sign(
    card: &mut dyn Transmit,
    primary: &KeyMaterial,
    drafts: &[SignatureDraft],
    pin: &str,
) -> Result<(Vec<Vec<u8>>, bool), String> {
    let prepared = ready(card, Which::User)?;
    let once = prepared.0.signing_password_stays_verified;
    let mut signed = Vec::new();
    let mut checked = true;
    for (index, draft) in drafts.iter().enumerate() {
        if index == 0 || !once {
            verify(card, &prepared, Password::UserSigning, pin)?;
        }
        let request = Command::sign(&draft.card_input())
            .and_then(|command| command.encode(Encoding::Short))
            .map_err(|error| error.to_string())?;
        let (signature, word) = fetch(card, request, "sign")?;
        if word != 0x9000 {
            return Err(format!(
                "sign: the card answered {word:04X}; nothing was exported"
            ));
        }
        match signature_verifies(primary, draft, &signature) {
            Some(false) => {
                return Err(
                    "the card's signature is not one its signature key made; nothing was exported"
                        .to_owned(),
                );
            }
            verified => checked &= verified.is_some(),
        }
        signed.push(
            draft
                .finish(&signature)
                .map_err(|error| format!("{error}; nothing was exported"))?,
        );
    }
    Ok((signed, checked))
}

/// `openpgp keys export-public`: the signature key as the primary key, with the decryption and
/// authentication keys as subkeys, each signature made by `PSO: COMPUTE DIGITAL SIGNATURE`
/// (`§7.2.10`) after `VERIFY` of `PW1` with reference `81`.
pub fn export_public(user_id: &str, reader: &str, host: &mut impl Host) -> Result<String, String> {
    if user_id.trim().is_empty()
        || user_id.len() > LONGEST_USER_ID
        || user_id.chars().any(char::is_control)
    {
        return Err(format!(
            "a user ID is 1 to {LONGEST_USER_ID} bytes of text on one line, such as \
             \"Name <name@example.org>\"; nothing was sent"
        ));
    }
    let now = u32::try_from(host.now())
        .map_err(|_| "the clock is past what a signature can record; nothing was sent")?;
    host.say(
        "the signature key signs once for the user ID and once for each other key there is. Each \
         signature counts on the card's counter; if the key waits for a touch, touch it each time",
    );
    let pin = ask(host, "User PIN")?;
    Which::User.check(&pin)?;
    let mut notes = Vec::new();
    let block = host.with_card(reader, &mut |card| {
        select_application(card)?;
        let bytes = application_data(card)?;
        let data = parse_application(&bytes)?;
        let primary = exported(card, &data, KeyRef::Signature)?.ok_or(
            "there is no signature key, and it has to be the primary key of the export; no PIN \
             was sent",
        )?;
        let decryption = exported(card, &data, KeyRef::Decryption)?;
        let authentication = exported(card, &data, KeyRef::Authentication)?;
        let unsigned = |error| format!("cannot make the signature: {error}; no PIN was sent");
        let created = now.max(primary.created);
        let mut drafts = vec![
            SignatureDraft::certification(
                &primary,
                user_id,
                KeyFlags::CERTIFY | KeyFlags::SIGN,
                created,
            )
            .map_err(unsigned)?,
        ];
        let subkeys: Vec<(PublicKeyPacket, KeyFlags)> = [
            (
                decryption,
                KeyFlags::ENCRYPT_COMMUNICATIONS | KeyFlags::ENCRYPT_STORAGE,
            ),
            (authentication, KeyFlags::AUTHENTICATE),
        ]
        .into_iter()
        .filter_map(|(packet, flags)| packet.map(|packet| (packet, flags)))
        .collect();
        for (subkey, flags) in &subkeys {
            let created = created.max(subkey.created);
            drafts.push(
                SignatureDraft::subkey_binding(&primary, subkey, *flags, created)
                    .map_err(unsigned)?,
            );
        }
        let (signed, checked) = sign(card, &primary.material, &drafts, &pin)?;
        if !checked {
            notes.push(
                "ybkit cannot check signatures of this algorithm; gpg checks them when it \
                 imports the key",
            );
        }
        let bound: Vec<(&PublicKeyPacket, &[u8])> = subkeys
            .iter()
            .zip(&signed[1..])
            .map(|((subkey, _), binding)| (subkey, binding.as_slice()))
            .collect();
        let block = public_key_block(&primary, user_id, &signed[0], &bound)
            .map_err(|error| format!("{error}; nothing was exported"))?;
        Ok(armor_public_key(&block).trim_end().to_owned())
    })?;
    for note in notes {
        host.say(note);
    }
    Ok(block)
}
