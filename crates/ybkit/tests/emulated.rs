//! The emulated device. Its `HMAC` is a stand-in that answers with the vector `RFC 4226` appendix D
//! gives for counter 0, so no hash is implemented here.

use ybkit::Command;
use ybkit::emulated::{Emulated, NAME, Refusal, Response, Settings};
use ybkit::management::read::{CapabilityBytes, DeviceInfo};
use ybkit::management::{CCID_READ_INS, CCID_WRITE_INS};
use ybkit::oath::Algorithm;
use ybkit::oath::command::{self, Credential, Factor, Form};
use ybkit::oath::response::{self, Outcome};

const MAC: [u8; 20] = [
    0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64, 0xb6, 0x5d, 0x8b, 0xa7, 0x66, 0x7f,
    0xb7, 0xcd, 0xe4, 0xb0,
];
const KEY: [u8; 20] = [0xee; 20];

type Hmac = fn(Algorithm, &[u8], &[u8]) -> Vec<u8>;

/// The vector for its own hash and counter; for anything else, bytes that show what was asked.
fn hmac(algorithm: Algorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    assert_eq!(key, KEY);
    if (algorithm, message) == (Algorithm::HmacSha1, &[0; 8]) {
        MAC.to_vec()
    } else {
        [&[algorithm.code()], message].concat()
    }
}

fn device() -> Emulated<Hmac> {
    let settings = Settings {
        firmware: [5, 4, 3],
        serial: Some(7),
        supported_usb: [0x02, 0x3f],
        enabled_usb: [0xff, 0xff],
        nfc: Some(([0x02, 0x3b], [0x00, 0x20])),
        auto_eject_timeout: 300,
        challenge_response_timeout: 15,
        device_flags: 0x40,
    };
    Emulated::new(settings, hmac as Hmac)
}

fn credential(name: &[u8]) -> Credential<'_> {
    Credential {
        name,
        algorithm: Algorithm::HmacSha1,
        factor: Factor::Totp,
        digits: 6,
        key: &KEY,
        only_increasing: false,
        require_touch: false,
    }
}

fn raw(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Command {
    Command {
        cla: 0,
        ins,
        p1,
        p2,
        data: data.to_vec(),
    }
}

fn ok(device: &mut Emulated<Hmac>, command: &Command) -> Vec<u8> {
    let Response { data, status } = device.oath(command).unwrap();
    assert_eq!(status, 0x9000, "{command:?}");
    data
}

fn put(device: &mut Emulated<Hmac>, credential: &Credential<'_>) {
    ok(device, &command::put(credential).unwrap());
}

/// Selected, with a time-based, a counter-based and a touch credential.
fn filled() -> Emulated<Hmac> {
    let mut device = device();
    ok(&mut device, &command::select());
    put(&mut device, &credential(b"t"));
    put(
        &mut device,
        &Credential {
            factor: Factor::Hotp {
                initial: Some([0, 0, 0, 1]),
            },
            ..credential(b"h")
        },
    );
    put(
        &mut device,
        &Credential {
            require_touch: true,
            ..credential(b"p")
        },
    );
    device
}

#[test]
fn it_says_it_is_emulated() {
    let mut device = device();
    let selected = response::parse_select(&ok(&mut device, &command::select())).unwrap();
    assert_eq!(selected.name, NAME);
    assert_eq!(selected.version, [5, 4, 3]);
    assert_eq!(selected.challenge, None);

    let answer = device.management(&raw(CCID_READ_INS, 0, 0, &[])).unwrap();
    assert_eq!(answer.status, 0x9000);
    let info = DeviceInfo::parse(&answer.data).unwrap();
    assert_eq!(info.form_factor, Some(0));
    assert_eq!(info.serial, Some(7));
    assert_eq!(info.enabled_usb, Some(CapabilityBytes::Two([0x02, 0x3f])));
    assert_eq!(info.enabled_nfc, Some([0x00, 0x20]));
    assert_eq!(info.locked, Some(false));
    assert_eq!(info.unknown, []);
}

#[test]
fn read_only_calls_change_nothing() {
    let mut device = filled();
    let before = device.state().clone();

    device.management(&raw(CCID_READ_INS, 0, 0, &[])).unwrap();
    ok(&mut device, &command::select());
    ok(&mut device, &command::list());
    for form in [Form::Full, Form::Truncated] {
        ok(
            &mut device,
            &command::calculate(b"t", &[0; 8], form).unwrap(),
        );
        ok(&mut device, &command::calculate_all(&[0; 8], form).unwrap());
    }
    for name in [b"h", b"p"] {
        let command = command::calculate(name, &[0; 8], Form::Full).unwrap();
        assert!(device.oath(&command).is_err());
    }

    assert_eq!(*device.state(), before);
}

#[test]
fn calculates_and_lists() {
    let mut device = filled();
    let listed = response::parse_list(&ok(&mut device, &command::list())).unwrap();
    let names: Vec<_> = listed.iter().map(|l| l.name.as_slice()).collect();
    assert_eq!(names, [b"t", b"h", b"p"]);

    let one = command::calculate(b"t", &[0; 8], Form::Truncated).unwrap();
    let code = response::parse_calculate(&ok(&mut device, &one)).unwrap();
    assert_eq!(code.decimal().as_deref(), Some("755224"));

    let full = command::calculate(b"t", &[0; 8], Form::Full).unwrap();
    let code = response::parse_calculate(&ok(&mut device, &full)).unwrap();
    assert_eq!(code.bytes, MAC);

    let all = command::calculate_all(&[0; 8], Form::Truncated).unwrap();
    let all = response::parse_calculate_all(&ok(&mut device, &all)).unwrap();
    assert!(matches!(all[0].1, Outcome::Calculated(_)));
    assert_eq!(all[1].1, Outcome::Hotp { digits: 6 });
    assert_eq!(all[2].1, Outcome::TouchRequired { digits: 6 });
}

#[test]
fn writes_change_state_and_report_documented_words() {
    let mut device = filled();
    let before = device.state().clone();

    put(&mut device, &credential(b"t"));
    assert_eq!(*device.state(), before, "the same credential again");

    let delete = raw(0x02, 0, 0, &[0x71, 1, b't']);
    ok(&mut device, &delete);
    assert_ne!(*device.state(), before);
    assert_eq!(device.oath(&delete).unwrap().status, 0x6984);
    let gone = command::calculate(b"t", &[], Form::Full).unwrap();
    assert_eq!(device.oath(&gone).unwrap().status, 0x6984);

    let broken = raw(0xa2, 0, 0, &[0x71, 9]);
    assert_eq!(device.oath(&broken).unwrap().status, 0x6a80);
    let validate = raw(0xa3, 0, 0, &[0x75, 0, 0x74, 0]);
    assert_eq!(device.oath(&validate).unwrap().status, 0x6984);

    ok(&mut device, &raw(0x04, 0xde, 0xad, &[]));
    assert_eq!(ok(&mut device, &command::list()), Vec::<u8>::new());
}

#[test]
fn what_no_document_says_is_refused_and_changes_nothing() {
    let mut fresh = device();
    assert_eq!(fresh.oath(&command::list()), Err(Refusal::NotSelected));

    let mut device = filled();
    let before = device.state().clone();
    let cases = [
        (raw(0x04, 0, 0, &[]), Refusal::Form),
        (raw(0x03, 0, 0, &[]), Refusal::SetCode),
        (command::send_remaining(), Refusal::SendRemaining),
        (raw(0xa4, 4, 0, &[1, 2, 3]), Refusal::Form),
        (raw(0x99, 0, 0, &[]), Refusal::Instruction(0x99)),
        (
            command::calculate(b"h", &[], Form::Full).unwrap(),
            Refusal::HotpCalculate,
        ),
        (
            command::calculate(b"p", &[], Form::Full).unwrap(),
            Refusal::TouchCalculate,
        ),
        (
            command::put(&Credential {
                digits: 6,
                ..credential(b"")
            })
            .unwrap(),
            Refusal::Credential,
        ),
    ];
    for (command, refusal) in cases {
        assert_eq!(device.oath(&command), Err(refusal), "{command:?}");
    }
    let write = raw(CCID_WRITE_INS, 0, 0, &[0]);
    assert_eq!(device.management(&write), Err(Refusal::ManagementWrite));
    let odd = raw(CCID_READ_INS, 1, 0, &[]);
    assert_eq!(device.management(&odd), Err(Refusal::Form));
    assert_eq!(*device.state(), before);
}

#[test]
fn harder_credentials_are_refused_when_calculated() {
    let mut device = device();
    ok(&mut device, &command::select());
    put(
        &mut device,
        &Credential {
            algorithm: Algorithm::HmacSha256,
            ..credential(b"s")
        },
    );
    let short = command::calculate(b"s", &[], Form::Truncated).unwrap();
    assert_eq!(device.oath(&short), Err(Refusal::Truncation));
    put(
        &mut device,
        &Credential {
            only_increasing: true,
            ..credential(b"s")
        },
    );
    let all = command::calculate_all(&[], Form::Full).unwrap();
    assert_eq!(device.oath(&all), Err(Refusal::OnlyIncreasing));
}

#[test]
fn keys_are_never_shown() {
    let device = filled();
    let shown = format!("{device:?} {:?}", device.state());
    assert!(
        !shown.contains("238") && !shown.contains("ee, ee"),
        "{shown}"
    );
}

#[test]
fn the_hmac_gets_the_challenge_and_the_credentials_hash() {
    let mut device = filled();
    put(
        &mut device,
        &Credential {
            algorithm: Algorithm::HmacSha256,
            ..credential(b"s")
        },
    );
    let ask = command::calculate(b"s", &[9, 8], Form::Full).unwrap();
    let code = response::parse_calculate(&ok(&mut device, &ask)).unwrap();
    assert_eq!(code.bytes, [Algorithm::HmacSha256.code(), 9, 8]);
}

#[test]
fn a_split_answer_needs_send_remaining() {
    let mut whole = filled();
    let expected = ok(&mut whole, &command::list());

    let mut device = filled().split_answers(std::num::NonZeroUsize::new(5).unwrap());
    let mut answer = device.oath(&command::list()).unwrap();
    assert_eq!(answer.status, 0x6100);
    let mut data = answer.data.clone();
    while answer.status == 0x6100 {
        answer = device.oath(&command::send_remaining()).unwrap();
        data.extend_from_slice(&answer.data);
    }
    assert_eq!(answer.status, 0x9000);
    assert_eq!(data, expected);
    assert_eq!(
        device.oath(&command::send_remaining()),
        Err(Refusal::SendRemaining)
    );
}

#[test]
fn only_long_answers_are_split_and_a_new_command_drops_the_rest() {
    let mut device = filled().split_answers(std::num::NonZeroUsize::new(5).unwrap());
    assert_eq!(device.oath(&command::select()).unwrap().status, 0x9000);
    assert_eq!(device.oath(&command::list()).unwrap().status, 0x6100);
    let missing = command::delete(b"x").unwrap();
    assert_eq!(device.oath(&missing).unwrap().status, 0x6984);
    assert_eq!(
        device.oath(&command::send_remaining()),
        Err(Refusal::SendRemaining)
    );
}
