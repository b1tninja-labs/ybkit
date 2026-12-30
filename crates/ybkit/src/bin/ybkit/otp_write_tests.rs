//! The `OTP` slot commands over the fake terminal and card. The secrets are invented for these
//! tests.

use super::Fake;
use crate::admin::run;

const OK: &[u8] = &[0x90, 0x00];
const BEFORE: &[u8] = &[5, 3, 1, 4, 5, 0, 0x90, 0x00];
const AFTER: &[u8] = &[5, 3, 1, 5, 5, 0, 0x90, 0x00];
const SELECT: [u8; 13] = [
    0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01,
];
const READ_STATUS: [u8; 4] = [0x00, 0x03, 0x00, 0x00];
const KEY_20: &str = "0102030405060708090a0b0c0d0e0f1011121314";

fn hex(bytes: &[u8]) -> String {
    let digit = |half: u8| char::from_digit(u32::from(half), 16).unwrap();
    bytes
        .iter()
        .flat_map(|&byte| [digit(byte >> 4), digit(byte & 0x0f)])
        .collect()
}

fn written(typed: &[&str]) -> Fake {
    Fake::new(typed, &[OK, BEFORE, AFTER])
}

/// The configure command: header, then the 52 bytes, of which the last two are the `CRC`.
fn configure(
    p1: u8,
    key: [u8; 16],
    uid: [u8; 6],
    fixed: &[u8],
    code: [u8; 6],
    flags: [u8; 3],
) -> Vec<u8> {
    let mut body = [0; 50];
    body[..fixed.len()].copy_from_slice(fixed);
    body[16..22].copy_from_slice(&uid);
    body[22..38].copy_from_slice(&key);
    body[38..44].copy_from_slice(&code);
    body[44] = u8::try_from(fixed.len()).unwrap();
    body[45..48].copy_from_slice(&flags);
    let mut command = vec![0x00, 0x01, p1, 0x00, 0x34];
    command.extend(body);
    command.extend(ybkit::otp::config::crc(&body));
    command
}

const FIRST_16: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

#[test]
fn each_mode_sends_select_status_and_one_write() {
    let split = [17, 18, 19, 20, 0, 0];
    for (words, typed, command) in [
        (
            &["chalresp", "1"][..],
            &["OVERWRITE-SLOT-1", KEY_20][..],
            configure(1, FIRST_16, split, &[], [0; 6], [0x04, 0x40, 0x26]),
        ),
        (
            &["chalresp", "2", "--touch", "--full-challenge"],
            &["OVERWRITE-SLOT-2", KEY_20],
            configure(3, FIRST_16, split, &[], [0; 6], [0x04, 0x40, 0x2a]),
        ),
        (
            &["hotp", "2"],
            &["OVERWRITE-SLOT-2", KEY_20],
            configure(3, FIRST_16, split, &[], [0; 6], [0x04, 0x60, 0x00]),
        ),
        (
            &["hotp", "1", "--digits", "8", "--no-enter"],
            &["OVERWRITE-SLOT-1", KEY_20],
            configure(1, FIRST_16, split, &[], [0; 6], [0x04, 0x40, 0x02]),
        ),
        (
            &["yubiotp", "1", "--public-id", "cccccccccccb"],
            &[
                "OVERWRITE-SLOT-1",
                "090909090909",
                "07070707070707070707070707070707",
            ],
            configure(
                1,
                [7; 16],
                [9; 6],
                &[0, 0, 0, 0, 0, 1],
                [0; 6],
                [0x04, 0x20, 0x00],
            ),
        ),
        (
            &["hotp", "1", "--new-access-code"],
            &[
                "OVERWRITE-SLOT-1",
                "LOCK-SLOT-1",
                KEY_20,
                "a1a2a3a4a5a6",
                "a1a2a3a4a5a6",
            ],
            configure(
                1,
                FIRST_16,
                split,
                &[],
                [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6],
                [0x04, 0x60, 0x00],
            ),
        ),
    ] {
        let mut args = vec!["otp"];
        args.extend(words);
        args.extend(["--reader", "Fake Reader 0"]);
        let mut host = written(typed);
        let text = run(&args, &mut host).unwrap();
        assert_eq!(
            host.sent(),
            [SELECT.to_vec(), READ_STATUS.to_vec(), command],
            "{words:?}"
        );
        assert!(host.asked_before_opening(), "{words:?}");
        assert!(
            text.contains("is written (configuration sequence 4 -> 5)"),
            "{text}"
        );
        // Nothing typed is shown again.
        let shown = format!("{text}\n{}", host.said.join("\n"));
        for secret in typed.iter().filter(|line| !line.contains("SLOT")) {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}

#[test]
fn generated_secrets_are_the_ones_written_and_shown() {
    let mut host = written(&["OVERWRITE-SLOT-1"]);
    let secret: Vec<u8> = (0x21..=0x34).collect();
    host.random.push_back(secret.clone());
    let args = ["otp", "chalresp", "1", "--generate", "--reader", "r"];
    let text = run(&args, &mut host).unwrap();
    let key = secret[..16].try_into().unwrap();
    let uid = [secret[16], secret[17], secret[18], secret[19], 0, 0];
    let command = configure(1, key, uid, &[], [0; 6], [0x04, 0x40, 0x26]);
    assert_eq!(host.sent()[2], command);
    let shown = format!("because --generate was given: {}", hex(&secret));
    assert!(text.ends_with(&shown), "{text}");
    assert!(host.random.is_empty());

    let mut host = written(&["OVERWRITE-SLOT-2"]);
    host.random.extend([vec![0x5a; 6], vec![0xc3; 16]]);
    let args = [
        "otp",
        "yubiotp",
        "2",
        "--public-id",
        "cc",
        "--generate-private-id",
        "--generate-key",
        "--reader",
        "r",
    ];
    let text = run(&args, &mut host).unwrap();
    let command = configure(3, [0xc3; 16], [0x5a; 6], &[0], [0; 6], [0x04, 0x20, 0x00]);
    assert_eq!(host.sent()[2], command);
    assert!(
        text.contains(&"5a".repeat(6)) && text.contains(&"c3".repeat(16)),
        "{text}"
    );
}

#[test]
fn what_was_generated_is_not_lost_when_the_write_cannot_be_confirmed() {
    let secret: Vec<u8> = (0x21..=0x34).collect();
    // No answer at all, an odd one, an unchanged sequence number, a refusal.
    for last in [
        None,
        Some(&[1, 0x90, 0x00][..]),
        Some(BEFORE),
        Some(&[0x69, 0x82]),
    ] {
        let answers: Vec<&[u8]> = [OK, BEFORE].into_iter().chain(last).collect();
        let mut host = Fake::new(&["OVERWRITE-SLOT-1"], &answers);
        host.random.push_back(secret.clone());
        let args = ["otp", "chalresp", "1", "--generate", "--reader", "r"];
        let error = run(&args, &mut host).unwrap_err();
        assert!(error.contains("UNCONFIRMED"), "{error}");
        assert!(error.contains(&hex(&secret)), "{error}");

        let mut host = Fake::new(&["OVERWRITE-SLOT-2"], &answers);
        host.random.extend([vec![0x5a; 6], vec![0xc3; 16]]);
        let args = "otp yubiotp 2 --public-id cc --generate-private-id --generate-key --reader r";
        let args: Vec<&str> = args.split(' ').collect();
        let error = run(&args, &mut host).unwrap_err();
        assert!(
            error.contains(&"5a".repeat(6)) && error.contains(&"c3".repeat(16)),
            "{error}"
        );
    }
    // Nothing was written, so nothing is shown.
    let mut host = Fake::new(&["OVERWRITE-SLOT-1"], &[OK, &[0x6d, 0x00]]);
    host.random.push_back(secret.clone());
    let args = ["otp", "chalresp", "1", "--generate", "--reader", "r"];
    let error = run(&args, &mut host).unwrap_err();
    assert!(!error.contains(&hex(&secret)), "{error}");
}

#[test]
fn a_missing_value_does_not_take_the_next_flag() {
    for words in [
        "otp chalresp 1 --reader --generate",
        "otp calculate 1 --challenge --reader --reader r",
    ] {
        let mut host = Fake::new(&["OVERWRITE-SLOT-1"], &[]);
        let words: Vec<&str> = words.split(' ').collect();
        let error = run(&words, &mut host).unwrap_err();
        assert!(error.starts_with("usage:"), "{words:?}: {error}");
        assert_eq!(host.sent().len(), 0);
    }
}

#[test]
fn a_refused_line_sends_nothing() {
    let chalresp: &[&str] = &["chalresp", "1", "--reader", "r"];
    let locked: &[&str] = &["hotp", "1", "--new-access-code", "--reader", "r"];
    let yubiotp: &[&str] = &["yubiotp", "1", "--public-id", "cc", "--reader", "r"];
    for (words, typed) in [
        // The wrong confirmation, the other slot's, or none.
        (chalresp, &["yes"][..]),
        (chalresp, &["OVERWRITE-SLOT-2", KEY_20]),
        (chalresp, &[]),
        (&["chalresp", "1", "--generate", "--reader", "r"], &["yes"]),
        (chalresp, &["OVERWRITE-SLOT-1", ""]),
        (
            chalresp,
            &[
                "OVERWRITE-SLOT-1",
                "0102030405060708090a0b0c0d0e0f101112131415",
            ],
        ),
        (chalresp, &["OVERWRITE-SLOT-1", "secretxx"]),
        (locked, &["OVERWRITE-SLOT-1", KEY_20]),
        (
            locked,
            &[
                "OVERWRITE-SLOT-1",
                "LOCK-SLOT-1",
                KEY_20,
                "000000000000",
                "000000000000",
            ],
        ),
        (
            locked,
            &[
                "OVERWRITE-SLOT-1",
                "LOCK-SLOT-1",
                KEY_20,
                "a1a2a3a4a5a6",
                "a1a2a3a4a5a7",
            ],
        ),
        (
            locked,
            &["OVERWRITE-SLOT-1", "LOCK-SLOT-1", KEY_20, "a1a2", "a1a2"],
        ),
        (
            yubiotp,
            &[
                "OVERWRITE-SLOT-1",
                "0909",
                "07070707070707070707070707070707",
            ],
        ),
        (yubiotp, &["OVERWRITE-SLOT-1", "090909090909", "0707"]),
        (
            &["yubiotp", "1", "--public-id", "aa", "--reader", "r"],
            &["OVERWRITE-SLOT-1"],
        ),
        (
            &["hotp", "1", "--digits", "7", "--reader", "r"],
            &["OVERWRITE-SLOT-1"],
        ),
        (&["calculate", "1", "--challenge", "", "--reader", "r"], &[]),
        (
            &["calculate", "1", "--challenge", "xy", "--reader", "r"],
            &[],
        ),
        (&["calculate", "1", "--reader", "r"], &[]),
        (&["chalresp", "3", "--reader", "r"], &[]),
        (&["chalresp", "1"], &[]),
        (&["chalresp", "1", KEY_20, "--reader", "r"], &[]),
        (&["chalresp", "1", "--no-enter", "--reader", "r"], &[]),
        (
            &["chalresp", "1", "--touch", "--touch", "--reader", "r"],
            &[],
        ),
        (&["delete", "1", "--reader", "r"], &[]),
        (&["swap", "--reader", "r"], &[]),
    ] {
        let mut args = vec!["otp"];
        args.extend(words);
        let mut host = written(typed);
        let error = run(&args, &mut host).unwrap_err();
        assert!(
            !host.opened() && host.sent().is_empty(),
            "{words:?} {typed:?}"
        );
        assert!(
            !error.contains(KEY_20) && !error.contains("secretxx"),
            "{error}"
        );
    }
}

#[test]
fn a_write_is_not_reported_without_a_new_sequence() {
    for last in [BEFORE, &[0x69, 0x82]] {
        let mut host = Fake::new(&["OVERWRITE-SLOT-1", KEY_20], &[OK, BEFORE, last]);
        let error = run(&["otp", "hotp", "1", "--reader", "r"], &mut host).unwrap_err();
        assert!(error.contains("not confirmed"), "{error}");
        // One write, never again.
        assert_eq!(host.sent().len(), 3);
    }
    // No write follows a status that cannot be read.
    let mut host = Fake::new(&["OVERWRITE-SLOT-1", KEY_20], &[OK, &[0x6d, 0x00]]);
    run(&["otp", "hotp", "1", "--reader", "r"], &mut host).unwrap_err();
    assert_eq!(host.sent().len(), 2);
}

#[test]
fn calculate_sends_the_challenge_and_prints_the_response() {
    let mut answer = vec![0xab; 20];
    answer.extend([0x90, 0x00]);
    for (slot, p1) in [("1", 0x30), ("2", 0x38)] {
        let mut host = Fake::new(&[], &[OK, &answer]);
        let args = [
            "otp",
            "calculate",
            slot,
            "--challenge",
            "010203",
            "--reader",
            "r",
        ];
        assert_eq!(run(&args, &mut host).unwrap(), "ab".repeat(20));
        assert_eq!(
            host.sent(),
            [SELECT.to_vec(), vec![0, 1, p1, 0, 3, 1, 2, 3]]
        );
    }
    let mut host = Fake::new(&[], &[OK, BEFORE]);
    let args = [
        "otp",
        "calculate",
        "1",
        "--challenge",
        "01",
        "--reader",
        "r",
    ];
    run(&args, &mut host).unwrap_err();
}

/// `yubico:ykpersonalize-manual`: the fixed string it gives for `Hello World!`.
const HELLO: [u8; 12] = [
    0x8b, 0x08, 0x0f, 0x0f, 0x12, 0x2c, 0x9a, 0x12, 0x15, 0x0f, 0x07, 0x9e,
];

#[test]
fn a_static_password_is_written_as_its_scan_codes() {
    let mut host = written(&["OVERWRITE-SLOT-1", "Hello World!", "Hello World!"]);
    let args = ["otp", "static", "1", "--reader", "r"];
    let text = run(&args, &mut host).unwrap();
    let command = configure(1, [0; 16], [0; 6], &HELLO, [0; 6], [0x04, 0x20, 0x02]);
    assert_eq!(
        host.sent(),
        [SELECT.to_vec(), READ_STATUS.to_vec(), command]
    );
    assert!(host.asked_before_opening());
    assert!(text.contains("TEST IT"), "{text}");
    let said = host.said.join("\n");
    assert!(said.contains("inferred: test the slot"), "{said}");
    assert!(!format!("{text}{said}").contains("Hello"));

    // 38 characters fill the three fields: `a` to `z`, then `A` to `L`.
    let long = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL";
    let codes: Vec<u8> = (0x04..=0x1d).chain(0x84..=0x8f).collect();
    let mut host = written(&["OVERWRITE-SLOT-2", long, long]);
    let args = ["otp", "static", "2", "--no-enter", "--reader", "r"];
    run(&args, &mut host).unwrap();
    let command = configure(
        3,
        codes[22..].try_into().unwrap(),
        codes[16..22].try_into().unwrap(),
        &codes[..16],
        [0; 6],
        [0x04, 0x00, 0x02],
    );
    assert_eq!(host.sent()[2], command);

    // ModHex, either case.
    let mut host = written(&["OVERWRITE-SLOT-1", "cbV", "cbV"]);
    let args = ["otp", "static", "1", "--layout", "modhex", "--reader", "r"];
    run(&args, &mut host).unwrap();
    let command = configure(
        1,
        [0; 16],
        [0; 6],
        &[0x06, 0x05, 0x99],
        [0; 6],
        [4, 0x20, 2],
    );
    assert_eq!(host.sent()[2], command);
}

#[test]
fn a_generated_static_password_is_drawn_evenly_and_shown_once() {
    // 248 and up are drawn again, a whole draw of them included.
    let mut first = vec![255; 64];
    first[..2].copy_from_slice(&[248, 0]);
    let mut second = vec![255; 64];
    second[..3].copy_from_slice(&[1, 61, 62]);
    let mut host = written(&["OVERWRITE-SLOT-1"]);
    host.random.extend([first.clone(), second.clone()]);
    let args = "otp static 1 --generate --length 4 --reader r";
    let args: Vec<&str> = args.split(' ').collect();
    let text = run(&args, &mut host).unwrap();
    let fixed = [0x84, 0x85, 0x26, 0x84];
    let command = configure(1, [0; 16], [0; 6], &fixed, [0; 6], [4, 0x20, 2]);
    assert_eq!(host.sent()[2], command);
    assert_eq!(text.matches("AB9A").count(), 1, "{text}");

    // Without --length, 32; `ModHex` takes every byte.
    let mut host = written(&["OVERWRITE-SLOT-1"]);
    host.random.push_back((192..=255).collect());
    let args = "otp static 1 --generate --layout modhex --reader r";
    let args: Vec<&str> = args.split(' ').collect();
    let text = run(&args, &mut host).unwrap();
    assert!(text.contains(&"cbdefghijklnrtuv".repeat(2)), "{text}");
    assert_eq!(host.sent()[2][5 + 44], 16);

    // An unconfirmed write keeps what was generated.
    for last in [None, Some(BEFORE), Some(&[0x69, 0x82][..])] {
        let answers: Vec<&[u8]> = [OK, BEFORE].into_iter().chain(last).collect();
        let mut host = Fake::new(&["OVERWRITE-SLOT-1"], &answers);
        host.random.extend([first.clone(), second.clone()]);
        let args = "otp static 1 --generate --length 4 --reader r";
        let args: Vec<&str> = args.split(' ').collect();
        let error = run(&args, &mut host).unwrap_err();
        assert!(
            error.contains("UNCONFIRMED") && error.contains("AB9A"),
            "{error}"
        );
    }
}

#[test]
fn a_refused_static_password_sends_nothing() {
    let long = "a".repeat(39);
    let long = long.as_str();
    for (words, typed) in [
        ("1 --reader r", &["yes"][..]),
        ("1 --reader r", &["OVERWRITE-SLOT-2", "Zq9xw", "Zq9xw"]),
        ("1 --reader r", &["OVERWRITE-SLOT-1", "", ""]),
        ("1 --reader r", &["OVERWRITE-SLOT-1", long, long]),
        ("1 --reader r", &["OVERWRITE-SLOT-1", "Zq9xw", "Zq9xW"]),
        ("1 --reader r", &["OVERWRITE-SLOT-1", "Zq9xw\t", "Zq9xw\t"]),
        ("1 --reader r", &["OVERWRITE-SLOT-1", "Zq9xé", "Zq9xé"]),
        (
            "1 --layout modhex --reader r",
            &["OVERWRITE-SLOT-1", "Zq9xw", "Zq9xw"],
        ),
        ("1 --layout fr --reader r", &["OVERWRITE-SLOT-1"]),
        ("1 --length 8 --reader r", &["OVERWRITE-SLOT-1"]),
        ("1 --generate --length 0 --reader r", &["OVERWRITE-SLOT-1"]),
        ("1 --generate --length 39 --reader r", &["OVERWRITE-SLOT-1"]),
        ("1 Zq9xw --reader r", &[]),
        ("1 --touch --reader r", &[]),
        ("1", &[]),
    ] {
        let mut args = vec!["otp", "static"];
        args.extend(words.split(' '));
        let mut host = written(typed);
        let error = run(&args, &mut host).unwrap_err();
        assert!(
            !host.opened() && host.sent().is_empty(),
            "{words} {typed:?}"
        );
        assert!(!error.contains("Zq9"), "{error}");
    }
}
