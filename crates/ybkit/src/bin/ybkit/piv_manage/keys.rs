//! Keys in their slots: `GENERATE ASYMMETRIC KEY PAIR` (`nist:sp800-73pt2-5§3.3.2`, the algorithm
//! identifiers of `sp800-78-5§6.2`) with Yubico's policy tags, and Yubico's metadata, attestation,
//! move and delete (`yubico:piv-extensions`, `piv-metadata`, `piv-attest`).

use std::fmt::Write as _;

use ybkit::Command;
use ybkit::piv::response::{Metadata, parse_public_key};
use ybkit::piv::{
    self, KeyAlgorithm, PIN_POLICY_TAG, PinPolicy, SLOT_ATTESTATION, TOUCH_POLICY_TAG, TouchPolicy,
    command,
};

use super::Policies;
use super::card::{
    METADATA_SINCE, ask_management_key, change, fetch, metadata, open, parts, refused, require,
    send, unlock,
};
use super::x509::{self, tlv};
use crate::admin::{Host, apdu, confirm};
use crate::openpgp::manage::pem;
use crate::pcsc::Transmit;

/// `INS` of `GENERATE ASYMMETRIC KEY PAIR`.
const GENERATE_INS: u8 = 0x47;
/// The control reference template and its mechanism identifier (Table 11).
const TEMPLATE: u32 = 0xac;
const MECHANISM: u32 = 0x80;
/// The template the public key comes back in (Table 12).
const PUBLIC_KEY: u32 = 0x7f49;
/// Attestation: `YubiKey` 4.3 (`yubico:piv-extensions§ATTESTATION`).
const ATTEST_SINCE: [u8; 3] = [4, 3, 0];
/// Move and delete: `YubiKey` 5.7.
const MOVE_SINCE: [u8; 3] = [5, 7, 0];
/// Policy tags are "only available in `YubiKey` 4 & 5".
pub const POLICY_SINCE: [u8; 3] = [4, 0, 0];
/// Cached touch is "valid from 4.3".
pub const CACHED_SINCE: [u8; 3] = [4, 3, 0];

/// The name a key algorithm goes by.
const fn algorithm_name(algorithm: KeyAlgorithm) -> &'static str {
    match algorithm {
        KeyAlgorithm::PinOrPuk => "PIN or PUK",
        KeyAlgorithm::TripleDes => "tdes",
        KeyAlgorithm::Aes128 => "aes128",
        KeyAlgorithm::Aes192 => "aes192",
        KeyAlgorithm::Aes256 => "aes256",
        KeyAlgorithm::Rsa1024 => "rsa1024",
        KeyAlgorithm::Rsa2048 => "rsa2048",
        KeyAlgorithm::Rsa3072 => "rsa3072",
        KeyAlgorithm::Rsa4096 => "rsa4096",
        KeyAlgorithm::EccP256 => "eccp256",
        KeyAlgorithm::EccP384 => "eccp384",
    }
}

/// Refuse policies the firmware does not have.
pub fn policies_fit(version: [u8; 3], policies: Policies) -> Result<(), String> {
    if policies.pin.is_some() || policies.touch.is_some() {
        require(version, POLICY_SINCE, "a PIN or touch policy")?;
    }
    if policies.touch == Some(TouchPolicy::Cached) {
        require(version, CACHED_SINCE, "a cached touch")?;
    }
    Ok(())
}

/// A public key as `PEM` (`RFC 7468` §13).
pub fn public_key_pem(algorithm: KeyAlgorithm, sent: &[u8]) -> Result<String, String> {
    let key = parse_public_key(sent).map_err(|error| format!("the public key: {error}"))?;
    let info = x509::public_key_info(algorithm, &key)
        .ok_or("the public key is not of the algorithm named")?;
    Ok(pem::encode_as("PUBLIC KEY", &info))
}

/// What the card says of the key in `slot`, which needs 5.3.
pub fn key_metadata(card: &mut dyn Transmit, slot: u8) -> Result<Metadata, String> {
    metadata(card, slot)?.map_err(|status| {
        format!("the card reports no key in slot {slot:02x} (GET METADATA answered {status:04X})")
    })
}

/// Whether the metadata shows the policies asked for. `None` when it does.
pub fn policy_difference(found: &Metadata, asked: Policies) -> Option<String> {
    let (pin, touch) = found
        .policy
        .unwrap_or((PinPolicy::Default, TouchPolicy::Default));
    let differs = asked.pin.is_some_and(|wanted| wanted != pin)
        || asked.touch.is_some_and(|wanted| wanted != touch);
    differs.then(|| format!("the card reports PIN policy {pin:?} and touch policy {touch:?}"))
}

/// The `GENERATE` command. **That Yubico's policy entries sit inside the template is inferred:**
/// `piv-extensions` says they are "valid for generate and import" and shows no `GENERATE` data.
fn generate_command(slot: u8, algorithm: KeyAlgorithm, policies: Policies) -> Command {
    let mut inner = tlv(MECHANISM, &[&[algorithm.code()]]);
    if let Some(policy) = policies.pin {
        inner.extend(tlv(u32::from(PIN_POLICY_TAG), &[&[policy.code()]]));
    }
    if let Some(policy) = policies.touch {
        inner.extend(tlv(u32::from(TOUCH_POLICY_TAG), &[&[policy.code()]]));
    }
    Command {
        cla: 0x00,
        ins: GENERATE_INS,
        p1: 0x00,
        p2: slot,
        data: tlv(TEMPLATE, &[&inner]),
    }
}

pub fn generate(
    slot: u8,
    algorithm: KeyAlgorithm,
    policies: Policies,
    reader: &str,
    host: &mut impl Host,
) -> Result<String, String> {
    if slot == SLOT_ATTESTATION {
        confirm(
            host,
            "REPLACE-ATTESTATION-KEY",
            &format!(
                "This replaces the attestation key on: {reader}\nThe one from the factory can \
                 NEVER be restored, not even by a reset"
            ),
        )?;
    } else {
        confirm(
            host,
            "OVERWRITE-KEY",
            &format!(
                "This makes a new key in slot {slot:02x} on: {reader}\nA key already there is \
                 destroyed"
            ),
        )?;
    }
    let key = ask_management_key(host)?;
    let request = generate_command(slot, algorithm, policies);
    let request = parts(&request, true)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        policies_fit(version, policies)?;
        unlock(card, version, &key)?;
        let (data, status) = send(card, &request, "generate key")?;
        if status != 0x9000 {
            return Err(refused("generate key", status));
        }
        let mut rest = data.as_slice();
        let Some((PUBLIC_KEY, sent)) = x509::next(&mut rest) else {
            return Err(
                "the card made a key, but its answer is not a public key template".to_owned(),
            );
        };
        let pem = public_key_pem(algorithm, sent)
            .map_err(|error| format!("the card made a key, but {error}"))?;
        if policies.pin.is_none() && policies.touch.is_none() {
            return Ok(pem);
        }
        if version < METADATA_SINCE {
            return Ok(format!(
                "The policies cannot be read back before firmware 5.3.\n{pem}"
            ));
        }
        let found = key_metadata(card, slot)
            .map_err(|error| format!("the card made a key, but {error}\n{pem}"))?;
        match policy_difference(&found, policies) {
            None => Ok(pem),
            Some(difference) => Err(format!(
                "the card made a key, but NOT with the policy asked for: {difference}\n{pem}"
            )),
        }
    })
}

pub fn info(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        require(version, METADATA_SINCE, "reading a slot's metadata")?;
        let found = key_metadata(card, slot)?;
        let mut text = format!("slot: {slot:02x}");
        if let Some(algorithm) = found.algorithm {
            let _ = write!(text, "\nalgorithm: {}", algorithm_name(algorithm));
        }
        if let Some((pin, touch)) = found.policy {
            let _ = write!(text, "\nPIN policy: {pin:?}\ntouch policy: {touch:?}");
        }
        if let Some(origin) = found.origin {
            let _ = write!(text, "\norigin: {origin:?}");
        }
        if let (Some(algorithm), Some(sent)) = (found.algorithm, &found.public_key) {
            let _ = write!(text, "\n{}", public_key_pem(algorithm, sent)?);
        }
        Ok(text)
    })
}

pub fn export(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        require(version, METADATA_SINCE, "reading a public key")?;
        let found = key_metadata(card, slot)?;
        match (found.algorithm, &found.public_key) {
            (Some(algorithm), Some(sent)) => public_key_pem(algorithm, sent),
            _ => Err("the card reports no public key for that slot".to_owned()),
        }
    })
}

/// `ATTEST`: the card signs a certificate with the key in `f9`. Nothing on it changes.
pub fn attest(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    if !piv::is_attestable_slot(slot) {
        return Err("that slot cannot be attested; nothing was sent".to_owned());
    }
    let request = apdu(&command::attest(slot), false)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        require(version, ATTEST_SINCE, "attestation")?;
        let (data, status) = fetch(card, &request, "attest")?;
        if status != 0x9000 {
            return Err(format!(
                "attest: the card answered {status:04X}; only a key generated on the device can \
                 be attested"
            ));
        }
        if pem::is_sequence(&data) {
            Ok(pem::encode(&data))
        } else {
            Err("attest: the answer is not one DER certificate".to_owned())
        }
    })
}

pub fn move_key(from: u8, to: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let request = command::move_key(from, to)
        .ok_or("a key cannot be moved to its own slot, or to or from f9; nothing was sent")?;
    confirm(
        host,
        "MOVE-KEY",
        &format!(
            "This moves the key in slot {from:02x} to slot {to:02x} on: {reader}\nA key already \
             in {to:02x} may be destroyed. Certificates do not move with keys"
        ),
    )?;
    let key = ask_management_key(host)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        require(version, MOVE_SINCE, "moving a key")?;
        key_metadata(card, from)?;
        unlock(card, version, &key)?;
        change(card, &request, "move key")?;
        Ok(format!(
            "the key of slot {from:02x} is now in slot {to:02x}"
        ))
    })
}

pub fn delete(slot: u8, reader: &str, host: &mut impl Host) -> Result<String, String> {
    let (word, loss) = if slot == SLOT_ATTESTATION {
        (
            "DELETE-ATTESTATION-KEY",
            format!(
                "This destroys the attestation key on: {reader}\nThe one from the factory can \
                 NEVER be restored, not even by a reset"
            ),
        )
    } else {
        (
            "DELETE-KEY",
            format!("This destroys the key in slot {slot:02x} on: {reader}"),
        )
    };
    confirm(host, word, &loss)?;
    let key = ask_management_key(host)?;
    host.with_card(reader, &mut |card| {
        let version = open(card)?;
        require(version, MOVE_SINCE, "deleting a key")?;
        key_metadata(card, slot)?;
        unlock(card, version, &key)?;
        change(card, &command::delete_key(slot), "delete key")?;
        Ok(format!("the key in slot {slot:02x} is deleted"))
    })
}
