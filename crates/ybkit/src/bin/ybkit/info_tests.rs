//! Each read-only command line over the fakes: the exact bytes sent, and nothing else. Every name,
//! serial number and value is invented.

use super::{Event, Fake, NOW, OK, PGP_SELECT, PIV_SELECT, go};

const OTP_SELECT: &[u8] = &[0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x20, 1, 1];
const OATH_SELECT: &[u8] = &[0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1];
/// An `OATH` `SELECT` answer without a password, and one with.
const OATH_OPEN: &[u8] = &[0x79, 3, 5, 7, 4, 0x71, 1, b'x', 0x90, 0x00];
const OATH_LOCKED: &[u8] = &[
    0x79, 3, 5, 7, 4, 0x71, 1, b'x', 0x74, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x90, 0x00,
];

fn answer(data: &[&[u8]], status: u16) -> Vec<u8> {
    let mut bytes = data.concat();
    bytes.extend(status.to_be_bytes());
    bytes
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if value.len() > 127 {
        bytes.push(0x81);
    }
    bytes.push(u8::try_from(value.len()).unwrap());
    bytes.extend(value);
    bytes
}

#[test]
fn device_info_over_ccid_selects_otp_and_reads_slot_13() {
    // The total, a serial number entry and the lock entry.
    let info = [9, 0x02, 4, 0, 0, 0x30, 0x39, 0x0a, 1, 0, 0x90, 0x00];
    let mut fake = Fake::new(&[], &[OK, &info]);
    let text = go("info --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [OTP_SELECT, &[0, 0x01, 0x13, 0]]);
    assert_eq!(fake.log.borrow()[0], Event::Open("R".to_owned()));
    assert!(text.contains("12345"), "{text}");
}

const MANAGEMENT_SELECT: &[u8] = &[0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17];

#[test]
fn device_info_without_an_otp_applet_is_read_from_the_management_application() {
    let info = [9, 0x02, 4, 0, 0, 0x30, 0x39, 0x0a, 1, 0, 0x90, 0x00];
    let mut fake = Fake::new(&[], &[&[0x6a, 0x82], OK, &info]);
    let text = go("info --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [OTP_SELECT, MANAGEMENT_SELECT, &[0, 0x1d, 0, 0]]
    );
    assert!(text.contains("12345"), "{text}");
}

#[test]
fn device_info_stops_when_the_otp_select_fails_any_other_way() {
    let mut fake = Fake::new(&[], &[&[0x69, 0x85]]);
    let error = go("info --reader R", &mut fake).unwrap_err();
    assert!(error.contains("6985"), "{error}");
    assert_eq!(fake.sent(), [OTP_SELECT]);
}

#[test]
fn otp_info_reads_the_status_and_nothing_else() {
    let mut fake = Fake::new(&[], &[OK, &[5, 7, 4, 3, 0x05, 0x00, 0x90, 0x00]]);
    let text = go("otp info --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [OTP_SELECT, &[0, 0x03, 0, 0]]);
    assert!(text.contains("slot 1: programmed, needs a touch"), "{text}");
    assert!(text.contains("slot 2: empty"), "{text}");
}

#[test]
fn openpgp_info_reads_the_application_data_without_a_pin() {
    let aid = [
        0xd2, 0x76, 0, 1, 0x24, 1, 0x03, 0x04, 0, 6, 0, 0, 0x30, 0x39, 0, 0,
    ];
    let mut prints = [0; 60];
    prints[..20].fill(0xab);
    let mut times = [0; 12];
    times[..4].copy_from_slice(&1_000_000_000_u32.to_be_bytes());
    let discretionary = [
        tlv(0xc1, &[0x01, 0x08, 0x00, 0x00, 0x11, 0x00]),
        tlv(0xc4, &[0, 127, 127, 127, 3, 0, 2]),
        tlv(0xc5, &prints),
        tlv(0xcd, &times),
        tlv(0xde, &[1, 1, 2, 0, 3, 0]),
        tlv(0xd6, &[3, 0x20]),
    ]
    .concat();
    let data = tlv(0x6e, &[tlv(0x4f, &aid), tlv(0x73, &discretionary)].concat());
    // The first part, then the rest: `61xx` is followed with `GET RESPONSE`.
    let (first, rest) = data.split_at(40);
    let first = answer(&[first], 0x6100 | u16::try_from(rest.len()).unwrap());
    // The name is `ISO 8859-1`; `E9` is its e with an acute accent.
    let holder = [
        tlv(0x5b, b"Doe<<Ren\xe9<Q"),
        [&[0x5f, 0x2d, 4][..], b"frde"].concat(),
        vec![0x5f, 0x35, 1, 0x32],
    ]
    .concat();
    let holder = answer(&[&tlv(0x65, &holder)], 0x9000);
    let url = answer(&[b"https://example.invalid/key.asc"], 0x9000);
    let counter = answer(&[&tlv(0x7a, &tlv(0x93, &[0, 0, 7]))], 0x9000);
    let mut fake = Fake::new(
        &[],
        &[
            OK,
            &first,
            &answer(&[rest], 0x9000),
            &holder,
            &url,
            &answer(&[], 0x6982),
            &counter,
        ],
    );
    let text = go("openpgp info --reader R", &mut fake).unwrap();
    let more = [0, 0xc0, 0, 0, u8::try_from(rest.len()).unwrap()];
    assert_eq!(
        fake.sent(),
        [
            PGP_SELECT,
            &[0, 0xca, 0, 0x6e, 0],
            &more,
            &[0, 0xca, 0, 0x65, 0],
            &[0, 0xca, 0x5f, 0x50, 0],
            &[0, 0xca, 0, 0x5e, 0],
            &[0, 0xca, 0, 0x7a, 0],
        ]
    );
    for line in [
        "OpenPGP version: 3.4",
        "serial: 12345",
        "user PIN tries left: 3",
        "admin PIN tries left: 2",
        "  status: generated on the card",
        "  algorithm: RSA 2048",
        "  fingerprint: ABABABAB",
        "  generated: 2001-09-09 01:46:40 UTC",
        "  touch: cached",
        "  fingerprint: none",
        "name: Doe, Ren\u{e9} Q",
        "language preferences: frde",
        "sex: female",
        "URL: https://example.invalid/key.asc",
        "login data: not read (the card answered 6982)",
        "signatures made: 7",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

/// `00 F7 00 xx`.
fn metadata(slot: u8) -> Vec<u8> {
    vec![0, 0xf7, 0, slot]
}

#[test]
fn piv_info_sends_no_verify_and_no_management_key() {
    let pin = [1, 1, 0xff, 5, 1, 1, 6, 2, 3, 2, 0x90, 0x00];
    let key = [1, 1, 0x0a, 2, 2, 0, 1, 5, 1, 1, 0x90, 0x00];
    // A key, sent in two parts.
    let first = [1, 1, 0x11, 2, 2, 2, 1, 0x61, 0x05];
    let second = [3, 1, 1, 0x90, 0x00];
    let version: &[u8] = &[5, 7, 4, 0x90, 0x00];
    let serial: &[u8] = &[0, 0, 0x30, 0x39, 0x90, 0x00];
    let mut answers: Vec<&[u8]> = vec![OK, version, serial, &pin, &pin, &key, &first, &second];
    let none: &[u8] = &[0x6a, 0x88];
    // 9c, 9d, 9e, 82 to 95 and f9.
    answers.extend([none; 24]);
    let mut fake = Fake::new(&[], &answers);
    let text = go("piv info --reader R", &mut fake).unwrap();
    let mut expected = vec![
        PIV_SELECT.to_vec(),
        vec![0, 0xfd, 0, 0],
        vec![0, 0xf8, 0, 0],
        metadata(0x80),
        metadata(0x81),
        metadata(0x9b),
        metadata(0x9a),
        vec![0, 0xc0, 0, 0],
        metadata(0x9c),
        metadata(0x9d),
        metadata(0x9e),
    ];
    expected.extend((0x82..=0x95).map(metadata));
    expected.push(metadata(0xf9));
    assert_eq!(fake.sent(), expected);
    for line in [
        "PIV version: 5.7.4",
        "serial: 12345",
        "PIN: tries left 2 of 3; value is default",
        "management key: Aes192",
        "slot 9a (authentication): EccP256; PIN policy Once, touch policy Never; Generated",
        "no key reported (the card answered 6A88): 9c 9d 9e 82",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

#[test]
fn piv_info_before_5_3_asks_for_no_metadata() {
    let mut fake = Fake::new(
        &[],
        &[OK, &[5, 2, 7, 0x90, 0x00], &[0, 0, 0, 1, 0x90, 0x00]],
    );
    go("piv info --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [PIV_SELECT, &[0, 0xfd, 0, 0], &[0, 0xf8, 0, 0]]
    );
}

#[test]
fn oath_info_sends_only_select() {
    for (selected, password) in [(OATH_OPEN, "not set"), (OATH_LOCKED, "password: set")] {
        let mut fake = Fake::new(&[], &[selected]);
        let text = go("oath info --reader R", &mut fake).unwrap();
        assert_eq!(fake.sent(), [OATH_SELECT]);
        assert!(text.contains("OATH version: 5.7.4"), "{text}");
        assert!(text.contains(password), "{text}");
    }
}

#[test]
fn oath_accounts_list_sends_list_and_send_remaining() {
    let data = [tlv(0x72, b"\x21alpha\x1b"), tlv(0x72, b"\x11beta")].concat();
    let (first, rest) = data.split_at(5);
    let mut fake = Fake::new(
        &[],
        &[
            OATH_OPEN,
            &answer(&[first], 0x6100),
            &answer(&[rest], 0x9000),
        ],
    );
    let text = go("oath accounts list --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [OATH_SELECT, &[0, 0xa1, 0, 0], &[0, 0xa5, 0, 0]]
    );
    assert_eq!(
        text,
        "(escaped) alpha\\u{1b}  (TOTP, HmacSha1)\nbeta  (HOTP, HmacSha1)"
    );
}

#[test]
fn oath_accounts_code_calculates_no_hotp_and_no_touch_credential() {
    let code = |name: &[u8], tag, value: &[u8]| [tlv(0x71, name), tlv(tag, value)].concat();
    let all = [
        code(b"plain", 0x76, &[6, 0, 0, 0x30, 0x39]),
        code(b"60/slow", 0x76, &[6, 0, 0, 0, 1]),
        code(b"counter", 0x77, &[6]),
        code(b"60/button", 0x7c, &[6]),
    ]
    .concat();
    let again = [0x76, 5, 8, 0, 0, 0, 42, 0x90, 0x00];
    let mut fake = Fake::new(&[], &[OATH_OPEN, &answer(&[&all], 0x9000), &again]);
    let text = go("oath accounts code --reader R", &mut fake).unwrap();
    let step = |period: u64| (NOW / period).to_be_bytes();
    let calculate_all = [&[0, 0xa4, 0, 1, 10, 0x74, 8][..], &step(30)].concat();
    let calculate = [
        &[0, 0xa2, 0, 1, 19, 0x71, 7][..],
        b"60/slow",
        &[0x74, 8],
        &step(60),
    ]
    .concat();
    assert_eq!(fake.sent(), [OATH_SELECT, &calculate_all, &calculate]);
    assert_eq!(
        text,
        "plain  012345\n60/slow  00000042\ncounter  HOTP, not calculated\n\
         60/button  needs a touch, not calculated"
    );
}

/// `getInfo` answers in two packets; `CTAPHID_INIT`, `getInfo` and `getPINRetries` are written.
#[test]
fn fido_info_sends_init_get_info_and_the_retry_count() {
    let mut fake = Fake::new(&[], &[]);
    // versions, extensions, aaguid, options and firmwareVersion.
    let mut body = vec![0x00, 0xa5, 0x01, 0x81, 0x68];
    body.extend(b"FIDO_2_0");
    body.extend([0x02, 0x81, 0x6b]);
    body.extend(b"hmac-secret");
    body.extend([0x03, 0x50]);
    body.extend([0x11; 16]);
    body.extend([0x04, 0xa1, 0x69]);
    body.extend(b"clientPin");
    body.extend([0xf5, 0x0e, 0x1a, 0x00, 0x05, 0x07, 0x04]);
    // More than the first packet holds.
    assert!(body.len() > 57);
    // Then `getPINRetries`, since a `PIN` is set.
    fake.replies = [body, vec![0x00, 0xa1, 0x03, 0x08]].into();
    let text = go("fido info --device /dev/fake", &mut fake).unwrap();
    let sent = fake.sent();
    assert_eq!(sent.len(), 3, "{sent:02x?}");
    assert_eq!(sent[0][..8], [0, 0xff, 0xff, 0xff, 0xff, 0x86, 0, 8]);
    let mut command = vec![0; 65];
    command[1..9].copy_from_slice(&[0, 0, 0, 3, 0x90, 0, 1, 0x04]);
    assert_eq!(sent[1], command);
    let mut retries = vec![0; 65];
    retries[1..12].copy_from_slice(&[0, 0, 0, 3, 0x90, 0, 4, 0x06, 0xa1, 0x02, 0x01]);
    assert_eq!(sent[2], retries);
    for line in [
        "PIN tries left: 8",
        "versions: FIDO_2_0",
        "aaguid: 11111111111111111111111111111111",
        "options: {clientPin=true}",
        "firmwareVersion: 329476",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

#[test]
fn a_reading_command_line_without_a_name_opens_nothing() {
    for words in [
        "info --reader",
        "piv info",
        "oath accounts code --reader",
        "otp info --device x",
        "fido info --reader x",
        "oath accounts add --reader R",
    ] {
        let mut fake = Fake::new(&[], &[]);
        assert!(go(words, &mut fake).is_err(), "{words}");
        assert!(!fake.opened(), "{words}");
    }
}
