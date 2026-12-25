//! The emulated device's `OpenPGP` commands. All certificate bytes are invented.

use ybkit::Command;
use ybkit::emulated::{Emulated, OpenPgpAccess, Refusal, Response, Settings};
use ybkit::oath::Algorithm;
use ybkit::openpgp::{self, AttestationKeyData, AttestedKey, TouchPolicy, TouchTarget};

type Hmac = fn(Algorithm, &[u8], &[u8]) -> Vec<u8>;

const ADMIN: OpenPgpAccess = OpenPgpAccess { pw3: true };
const TARGETS: [TouchTarget; 4] = [
    TouchTarget::Signature,
    TouchTarget::Decryption,
    TouchTarget::Authentication,
    TouchTarget::Attestation,
];
const KEYS: [AttestedKey; 3] = [
    AttestedKey::Signature,
    AttestedKey::Decryption,
    AttestedKey::Authentication,
];

/// Selected, with `PW3` stated.
fn with_firmware(firmware: [u8; 3]) -> Emulated<Hmac> {
    let settings = Settings {
        firmware,
        ..Settings::default()
    };
    let hmac: Hmac = |_, _, _| Vec::new();
    let mut device = Emulated::new(settings, hmac);
    device.set_openpgp_access(ADMIN);
    ok(&mut device, &openpgp::select());
    device
}

fn device() -> Emulated<Hmac> {
    with_firmware([5, 7, 1])
}

fn ok(device: &mut Emulated<Hmac>, command: &Command) -> Vec<u8> {
    let Response { data, status } = device.openpgp(command).unwrap();
    assert_eq!(status, 0x9000, "{command:?}");
    data
}

fn put_certificate(bytes: &[u8]) -> Command {
    openpgp::put_attestation_certificate(bytes).unwrap()
}

#[test]
fn nothing_but_select_is_answered_before_it() {
    let hmac: Hmac = |_, _, _| Vec::new();
    let mut device = Emulated::new(Settings::default(), hmac);
    for command in [
        openpgp::attest(AttestedKey::Signature),
        openpgp::select_certificate(AttestedKey::Signature),
        openpgp::get_certificate(),
        openpgp::get_touch_policy(TouchTarget::Signature),
        openpgp::set_touch_policy(TouchTarget::Signature, TouchPolicy::Enabled),
    ] {
        assert_eq!(device.openpgp(&command), Err(Refusal::NotSelected));
    }
    assert_eq!(ok(&mut device, &openpgp::select()), []);
}

#[test]
fn each_key_has_its_own_certificate() {
    let mut device = device();
    assert_eq!(ok(&mut device, &openpgp::get_certificate()), []);
    for (key, byte) in KEYS.into_iter().zip(1..) {
        device.store_cardholder_certificate(key, &[byte]);
    }
    for (key, byte) in KEYS.into_iter().zip(1..) {
        ok(&mut device, &openpgp::select_certificate(key));
        assert_eq!(ok(&mut device, &openpgp::get_certificate()), [byte]);
    }
    // Selecting the application again points at the first, the authentication key's.
    ok(&mut device, &openpgp::select());
    assert_eq!(ok(&mut device, &openpgp::get_certificate()), [3]);
}

#[test]
fn a_later_selection_is_not_trusted_across_another_object() {
    let mut device = device();
    let other = openpgp::get_touch_policy(TouchTarget::Signature);
    ok(
        &mut device,
        &openpgp::select_certificate(AttestedKey::Signature),
    );
    ok(&mut device, &other);
    let read = openpgp::get_certificate();
    assert_eq!(device.openpgp(&read), Err(Refusal::Pointer));
    ok(
        &mut device,
        &openpgp::select_certificate(AttestedKey::Authentication),
    );
    ok(&mut device, &other);
    ok(&mut device, &read);
}

#[test]
fn no_attestation_statement_or_factory_certificate_is_made() {
    let mut device = device();
    let before = device.state().clone();
    for key in KEYS {
        let attest = openpgp::attest(key);
        assert_eq!(device.openpgp(&attest), Err(Refusal::Certificate));
    }
    let read = openpgp::get_attestation_certificate();
    assert_eq!(device.openpgp(&read), Err(Refusal::Certificate));
    assert_eq!(*device.state(), before);
}

#[test]
fn a_replaced_attestation_certificate_is_read_back() {
    let mut device = device();
    ok(&mut device, &put_certificate(&[0x30, 0x01]));
    let read = openpgp::get_attestation_certificate();
    assert_eq!(ok(&mut device, &read), [0x30, 0x01]);
    ok(&mut device, &put_certificate(&[0x30, 0x02]));
    assert_eq!(ok(&mut device, &read), [0x30, 0x02]);
}

#[test]
fn attestation_key_data_is_kept_apart_once_written() {
    let mut device = device();
    for (item, byte) in AttestationKeyData::ALL.iter().copied().zip(1..) {
        let read = openpgp::get_attestation_key_data(item);
        assert_eq!(device.openpgp(&read), Err(Refusal::KeyData));
        let width = match item {
            AttestationKeyData::Algorithm => 6,
            AttestationKeyData::GenerationDate => 4,
            _ => 20,
        };
        let value = vec![byte; width];
        let put = openpgp::put_attestation_key_data(item, &value).unwrap();
        ok(&mut device, &put);
        assert_eq!(ok(&mut device, &read), value);
    }
    let first = openpgp::get_attestation_key_data(AttestationKeyData::Algorithm);
    assert_eq!(ok(&mut device, &first), [1; 6]);
}

#[test]
fn attestation_key_data_needs_pw3_firmware_and_a_documented_width() {
    let item = AttestationKeyData::Fingerprint;
    let put = openpgp::put_attestation_key_data(item, &[7; 20]).unwrap();
    let read = openpgp::get_attestation_key_data(item);

    let mut old = with_firmware([5, 1, 9]);
    for command in [&put, &read] {
        assert_eq!(old.openpgp(command), Err(Refusal::Firmware), "{command:?}");
    }

    let mut device = with_firmware([5, 2, 0]);
    let before = device.state().clone();
    let mut short = put.clone();
    short.data.pop();
    assert_eq!(device.openpgp(&short), Err(Refusal::Form));
    device.set_openpgp_access(OpenPgpAccess::default());
    assert_eq!(device.openpgp(&put).unwrap().status, 0x6982);
    assert_eq!(*device.state(), before);
    device.set_openpgp_access(ADMIN);
    ok(&mut device, &put);
}

#[test]
fn writes_need_pw3() {
    let mut device = device();
    device.set_openpgp_access(OpenPgpAccess::default());
    let before = device.state().clone();
    for command in [
        put_certificate(&[0x30]),
        openpgp::set_touch_policy(TouchTarget::Signature, TouchPolicy::Permanent),
    ] {
        assert_eq!(device.openpgp(&command).unwrap().status, 0x6982);
    }
    assert_eq!(*device.state(), before);
}

#[test]
fn each_touch_policy_is_kept_apart_and_a_permanent_one_stays() {
    for permanent in [TouchPolicy::Permanent, TouchPolicy::PermanentCached] {
        let mut device = device();
        for target in TARGETS {
            let read = openpgp::get_touch_policy(target);
            assert_eq!(ok(&mut device, &read), [0x00, 0x20]);
            ok(&mut device, &openpgp::set_touch_policy(target, permanent));
            assert_eq!(ok(&mut device, &read), [permanent.code(), 0x20]);
            let before = device.state().clone();
            for policy in [TouchPolicy::Disabled, permanent] {
                let again = openpgp::set_touch_policy(target, policy);
                assert_eq!(device.openpgp(&again), Err(Refusal::Permanent));
            }
            assert_eq!(*device.state(), before);
        }
    }
    let mut device = device();
    let target = TouchTarget::Decryption;
    for policy in [TouchPolicy::Cached, TouchPolicy::Disabled] {
        ok(&mut device, &openpgp::set_touch_policy(target, policy));
    }
}

#[test]
fn firmware_limits() {
    let attestation = [
        openpgp::attest(AttestedKey::Signature),
        openpgp::select_certificate(AttestedKey::Signature),
        openpgp::get_attestation_certificate(),
        put_certificate(&[0x30]),
        openpgp::get_touch_policy(TouchTarget::Attestation),
        openpgp::set_touch_policy(TouchTarget::Attestation, TouchPolicy::Enabled),
    ];
    let mut old = with_firmware([5, 1, 9]);
    for command in &attestation {
        assert_eq!(old.openpgp(command), Err(Refusal::Firmware), "{command:?}");
    }
    // The same without the password, so firmware is checked first.
    old.set_openpgp_access(OpenPgpAccess::default());
    for command in &attestation {
        assert_eq!(old.openpgp(command), Err(Refusal::Firmware), "{command:?}");
    }
    old.set_openpgp_access(OpenPgpAccess { pw3: true });
    let sign = TouchTarget::Signature;
    ok(
        &mut old,
        &openpgp::set_touch_policy(sign, TouchPolicy::Enabled),
    );

    let mut first = with_firmware([5, 2, 2]);
    for policy in [TouchPolicy::Cached, TouchPolicy::PermanentCached] {
        let set = openpgp::set_touch_policy(sign, policy);
        assert_eq!(first.openpgp(&set), Err(Refusal::Firmware));
    }
    // The certificate slots start at 5.2.3; the flag of the attestation key does not.
    for command in &attestation[1..4] {
        assert_eq!(
            first.openpgp(command),
            Err(Refusal::Firmware),
            "{command:?}"
        );
    }
    ok(&mut first, &attestation[5]);
    let mut caching = with_firmware([5, 2, 3]);
    ok(
        &mut caching,
        &openpgp::set_touch_policy(sign, TouchPolicy::Cached),
    );
}

#[test]
fn malformed_commands_change_nothing() {
    let mut device = device();
    let before = device.state().clone();
    let changed = |mut command: Command, change: fn(&mut Command)| {
        change(&mut command);
        command
    };
    let set = || openpgp::set_touch_policy(TouchTarget::Signature, TouchPolicy::Enabled);
    let cases = [
        changed(openpgp::select(), |c| c.data.push(0)),
        changed(openpgp::attest(AttestedKey::Signature), |c| c.p1 = 4),
        changed(openpgp::attest(AttestedKey::Signature), |c| c.cla = 0),
        changed(openpgp::select_certificate(AttestedKey::Signature), |c| {
            c.p1 = 3;
        }),
        changed(openpgp::get_certificate(), |c| c.p2 = 0),
        changed(set(), |c| c.data[0] = 5),
        changed(set(), |c| c.data[1] = 0),
        changed(set(), |c| c.data.truncate(1)),
        changed(set(), |c| c.p1 = 1),
        changed(set(), |c| c.p2 = 0xde),
        changed(put_certificate(&[0x30]), |c| c.data.clear()),
        changed(put_certificate(&[0x30]), |c| c.data = vec![0; 2049]),
    ];
    for command in cases {
        let refusal = device.openpgp(&command);
        if command.cla == 0 && command.ins == 0xfb {
            assert_eq!(refusal, Err(Refusal::Instruction(0xfb)));
        } else {
            assert_eq!(refusal, Err(Refusal::Form), "{command:?}");
        }
    }
    let next = changed(openpgp::get_certificate(), |c| c.ins = 0xcc);
    assert_eq!(device.openpgp(&next), Err(Refusal::Instruction(0xcc)));
    assert_eq!(*device.state(), before);
}

#[test]
fn certificate_bytes_are_not_shown() {
    let mut device = device();
    device.store_cardholder_certificate(AttestedKey::Signature, &[0xee; 3]);
    ok(&mut device, &put_certificate(&[0xe7; 3]));
    let shown = format!("{device:?} {:?}", device.state());
    for bytes in ["238", "231", "ee, ee", "e7, e7"] {
        assert!(!shown.contains(bytes), "{shown}");
    }
}
