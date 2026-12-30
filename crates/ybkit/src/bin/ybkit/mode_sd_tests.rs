//! `config mode` over the smart card, its refusals, and `sd info`, over the fake terminal and card.

use super::Fake;
use crate::admin::run;

const OK: &[u8] = &[0x90, 0x00];
const SELECT_OTP: [u8; 13] = [
    0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01,
];
const READ_STATUS: [u8; 4] = [0x00, 0x03, 0x00, 0x00];

fn status(major: u8) -> [u8; 8] {
    [major, 4, 9, 1, 5, 0, 0x90, 0x00]
}

fn go(words: &str, host: &mut Fake) -> Result<String, String> {
    let words: Vec<&str> = words.split(' ').collect();
    run(&words, host)
}

#[test]
fn a_mode_is_written_once_to_the_otp_application() {
    for (words, data) in [
        ("config mode otp+ccid --reader r", [2, 15, 0, 0]),
        (
            "config mode otp+u2f+ccid --chalresp-timeout 30 --reader r",
            [6, 30, 0, 0],
        ),
    ] {
        for major in [3, 4] {
            let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &status(major), OK]);
            let text = go(words, &mut host).unwrap();
            let mut write = vec![0x00, 0x01, 0x11, 0x00, 0x04];
            write.extend(data);
            assert_eq!(
                host.sent(),
                [SELECT_OTP.to_vec(), READ_STATUS.to_vec(), write]
            );
            assert!(host.asked_before_opening());
            assert!(text.contains("NOT verified"), "{text}");
        }
    }
    // The warning names what goes.
    let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &status(4), OK]);
    go("config mode otp+ccid --reader r", &mut host).unwrap();
    let said = host.said.join("\n");
    assert!(said.contains("U2F/FIDO: signing in"), "{said}");
    assert!(!said.contains("CCID: OATH") && !said.contains("OTP: a touch"));
}

#[test]
fn a_mode_is_not_written_to_another_firmware_or_reported_when_refused() {
    for major in [2, 5] {
        let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &status(major), OK]);
        let error = go("config mode otp+ccid --reader r", &mut host).unwrap_err();
        assert!(error.contains("nothing was written"), "{error}");
        assert_eq!(host.sent().len(), 2);
    }
    let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &[0x6d, 0x00]]);
    go("config mode otp+ccid --reader r", &mut host).unwrap_err();
    assert_eq!(host.sent().len(), 2);
    let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &status(4), &[0x69, 0x82]]);
    let error = go("config mode otp+ccid --reader r", &mut host).unwrap_err();
    assert!(error.contains("not confirmed"), "{error}");
    assert_eq!(host.sent().len(), 3);
}

#[test]
fn a_mode_that_could_not_be_undone_is_refused_before_anything() {
    for words in [
        // Each way of setting it, and the modes that lose that way.
        "config mode otp --reader r",
        "config mode ccid --reader r",
        "config mode u2f --reader r",
        "config mode otp+u2f --reader r",
        "config mode u2f+ccid --reader r",
        "config mode otp --device /dev/fake",
        "config mode ccid --device /dev/fake",
        "config mode otp+ccid --device /dev/fake",
        // And lines that are not one.
        "config mode all --reader r",
        "config mode otp+ccid",
        "config mode otp+ccid --reader r --device /dev/fake",
        "config mode otp+ccid --reader r --touch-eject",
        "config mode otp+ccid --reader r --autoeject-timeout 10",
        "config mode otp+ccid --reader r --chalresp-timeout 0",
        "config mode otp+ccid --reader r --chalresp-timeout 256",
        "config mode otp+ccid --reader",
    ] {
        let mut host = Fake::new(&["SWITCH-MODE"], &[OK, &status(4), OK]);
        go(words, &mut host).unwrap_err();
        assert!(!host.opened() && host.sent().is_empty(), "{words}");
    }
    for typed in [&["yes"][..], &[]] {
        let mut host = Fake::new(typed, &[OK, &status(4), OK]);
        go("config mode otp+ccid --reader r", &mut host).unwrap_err();
        assert!(!host.opened(), "{typed:?}");
    }
}

const SELECT_SD: [u8; 13] = [
    0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00,
];

fn get(p1: u8, p2: u8) -> Vec<u8> {
    vec![0x00, 0xca, p1, p2, 0x00]
}

#[test]
fn sd_info_sends_select_and_get_data_only() {
    let keys: &[u8] = &[
        0xe0, 0x0c, 0xc0, 0x04, 0x01, 0xff, 0x88, 0x10, 0xc0, 0x04, 0x13, 0x01, 0xb1, 0x20, 0x90,
        0x00,
    ];
    let mut host = Fake::new(
        &[],
        &[
            OK,
            // The first part, and the rest under `GET RESPONSE`.
            &[0xe0, 0x0c, 0xc0, 0x04, 0x01, 0xff, 0x61, 0x08],
            &keys[6..],
            &[0x73, 0x01, 0xaa, 0x90, 0x00],
            &[0x40, 0x90, 0x90, 0x00],
            &[0x6a, 0x88],
            &[0x6a, 0x88],
        ],
    );
    let text = go("sd info --reader r", &mut host).unwrap();
    assert_eq!(
        host.sent(),
        [
            SELECT_SD.to_vec(),
            get(0x00, 0xe0),
            vec![0x00, 0xc0, 0x00, 0x00],
            get(0x00, 0x66),
            get(0x9f, 0x7f),
            get(0xff, 0x33),
            get(0xff, 0x34),
        ]
    );
    assert!(
        text.contains("key id 01 (SCP03), version ff (the factory SCP03 version): type 88 (AES)"),
        "{text}"
    );
    assert!(
        text.contains("key id 13 (SCP11b), version 01: type b1"),
        "{text}"
    );
    assert!(text.contains("card recognition data: 7301aa"), "{text}");
    assert!(text.contains("CPLC: 4090"), "{text}");
    assert!(
        text.contains("KLCC CA identifiers: the card answered 6A88"),
        "{text}"
    );
}

#[test]
fn sd_info_stops_at_a_refused_select_and_shows_what_it_cannot_read() {
    let mut host = Fake::new(&[], &[&[0x6a, 0x82]]);
    go("sd info --reader r", &mut host).unwrap_err();
    assert_eq!(host.sent(), [SELECT_SD.to_vec()]);
    let none: &[u8] = &[0x6a, 0x88];
    let mut host = Fake::new(
        &[],
        &[OK, &[0xc0, 0x09, 0x01, 0x90, 0x00], none, none, none, none],
    );
    let text = go("sd info --reader r", &mut host).unwrap();
    assert!(text.contains("key information: c00901"), "{text}");
    for words in [
        "sd info",
        "sd reset --reader r",
        "sd info --reader r --force",
    ] {
        let mut host = Fake::new(&[], &[OK]);
        go(words, &mut host).unwrap_err();
        assert!(!host.opened(), "{words}");
    }
}
