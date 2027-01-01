//! `hsmauth` over the fake terminal and card. Every key and password here is invented.

use super::Fake;
use crate::admin::run;

const OK: &[u8] = &[0x90, 0x00];
const SELECT: [u8; 13] = [
    0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01,
];
const LIST: [u8; 4] = [0x00, 0x05, 0x00, 0x00];
const TRIES: [u8; 4] = [0x00, 0x09, 0x00, 0x00];
const EIGHT: &[u8] = &[0x08, 0x90, 0x00];
/// One credential, `abc`.
const ONE: &[u8] = &[
    0x72, 0x07, 0x26, 0x00, 0x61, 0x62, 0x63, 0x00, 0x04, 0x90, 0x00,
];

const OLD: &str = "000102030405060708090a0b0c0d0e0f";
const NEW: &str = "101112131415161718191a1b1c1d1e1f";
const ENC: &str = "202122232425262728292a2b2c2d2e2f";
const MAC: &str = "303132333435363738393a3b3c3d3e3f";
const PASSWORD: &str = "404142434445464748494a4b4c4d4e4f";

fn go(words: &[&str], host: &mut Fake) -> Result<String, String> {
    let mut line = vec!["hsmauth"];
    line.extend_from_slice(words);
    line.extend(["--reader", "r"]);
    run(&line, host)
}

/// Sixteen bytes counting up from `first`, under `tag`.
fn counting(tag: u8, first: u8) -> Vec<u8> {
    let mut entry = vec![tag, 0x10];
    entry.extend(first..first + 16);
    entry
}

/// The text of everything said and returned, to check that no secret is in it.
fn no_secret(host: &Fake, result: &Result<String, String>) {
    let mut text = host.said.join("\n");
    text.push_str(match result {
        Ok(text) | Err(text) => text,
    });
    for secret in [OLD, NEW, ENC, MAC, PASSWORD] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn info_reads_the_version_and_the_tries() {
    let mut host = Fake::new(&[], &[OK, &[5, 7, 1, 0x90, 0x00], EIGHT]);
    let text = go(&["info"], &mut host).unwrap();
    assert_eq!(
        host.sent(),
        [
            SELECT.to_vec(),
            vec![0x00, 0x07, 0x00, 0x00],
            TRIES.to_vec()
        ]
    );
    assert_eq!(
        text,
        "YubiHSM Auth version: 5.7.1\nmanagement key tries left: 8"
    );
    // A card without the application is asked nothing more.
    let mut host = Fake::new(&[], &[&[0x6a, 0x82]]);
    go(&["info"], &mut host).unwrap_err();
    assert_eq!(host.sent(), [SELECT.to_vec()]);
    // An answer of another width is not read.
    let mut host = Fake::new(&[], &[OK, &[5, 7, 1, 2, 0x90, 0x00], EIGHT]);
    go(&["info"], &mut host).unwrap_err();
    let mut host = Fake::new(&[], &[OK, &[5, 7, 0x90, 0x00]]);
    go(&["info"], &mut host).unwrap_err();
    let mut host = Fake::new(&[], &[OK, &[5, 7, 1, 0x90, 0x00], &[8, 8, 0x90, 0x00]]);
    go(&["info"], &mut host).unwrap_err();
}

#[test]
fn the_list_is_shown_and_continued() {
    let mut host = Fake::new(
        &[],
        &[
            OK,
            &[0x72, 0x07, 0x26, 0x00, 0x61, 0x62, 0x61, 0x09],
            &[
                0x63, 0x00, 0x04, 0x72, 0x05, 0x27, 0x01, 0x1b, 0x00, 0x00, 0x90, 0x00,
            ],
        ],
    );
    let text = go(&["credentials", "list"], &mut host).unwrap();
    assert_eq!(
        host.sent(),
        [SELECT.to_vec(), LIST.to_vec(), vec![0x00, 0xc0, 0x00, 0x00]]
    );
    assert_eq!(
        text,
        "abc  (AES-128, no touch, 4 password tries left)\n\
         (escaped) \\u{1b}  (key type 27, needs a touch, 0 password tries left)"
    );
    let mut host = Fake::new(&[], &[OK, OK]);
    assert_eq!(
        go(&["credentials", "list"], &mut host).unwrap(),
        "no credentials"
    );
}

#[test]
fn reset_is_sent_once_after_its_word() {
    let mut host = Fake::new(&["ERASE-HSMAUTH"], &[OK, OK]);
    go(&["reset"], &mut host).unwrap();
    assert_eq!(host.sent(), [SELECT.to_vec(), vec![0x00, 0x06, 0xde, 0xad]]);
    assert!(host.asked_before_opening());
    let mut host = Fake::new(&["ERASE-HSMAUTH"], &[OK, &[0x69, 0x82]]);
    go(&["reset"], &mut host).unwrap_err();
    assert_eq!(host.sent().len(), 2);
}

fn add_typed() -> [&'static str; 6] {
    ["ADD-CREDENTIAL", OLD, ENC, MAC, PASSWORD, PASSWORD]
}

#[test]
fn a_credential_is_added_with_these_bytes() {
    for (words, touch) in [
        (&["credentials", "symmetric", "xy"][..], 0),
        (&["credentials", "symmetric", "xy", "--touch"], 1),
        (&["credentials", "symmetric", "--touch", "xy"], 1),
    ] {
        let mut host = Fake::new(&add_typed(), &[OK, ONE, EIGHT, OK, OK]);
        let result = go(words, &mut host);
        assert_eq!(result.as_deref(), Ok("the credential \"xy\" is added"));
        let mut add = vec![0x00, 0x01, 0x00, 0x00, 0x52];
        add.extend(counting(0x7b, 0x00));
        add.extend([0x71, 0x02, b'x', b'y', 0x74, 0x01, 0x26]);
        add.extend(counting(0x75, 0x20));
        add.extend(counting(0x76, 0x30));
        add.extend(counting(0x73, 0x40));
        add.extend([0x7a, 0x01, touch]);
        assert_eq!(
            host.sent(),
            [
                SELECT.to_vec(),
                LIST.to_vec(),
                TRIES.to_vec(),
                SELECT.to_vec(),
                add
            ]
        );
        assert!(
            host.said
                .contains(&"management key tries left: 8".to_owned())
        );
        no_secret(&host, &result);
    }
}

#[test]
fn a_credential_is_deleted_with_these_bytes() {
    let mut host = Fake::new(&["DELETE-CREDENTIAL", "default"], &[OK, ONE, EIGHT, OK, OK]);
    let result = go(&["credentials", "delete", "abc"], &mut host);
    assert_eq!(result.as_deref(), Ok("the credential \"abc\" is deleted"));
    let mut delete = vec![0x00, 0x02, 0x00, 0x00, 0x17, 0x7b, 0x10];
    delete.extend([0; 16]);
    delete.extend([0x71, 0x03, b'a', b'b', b'c']);
    assert_eq!(
        host.sent(),
        [
            SELECT.to_vec(),
            LIST.to_vec(),
            TRIES.to_vec(),
            SELECT.to_vec(),
            delete
        ]
    );
    assert!(
        host.said
            .iter()
            .any(|line| line.starts_with("abc  (AES-128"))
    );
}

#[test]
fn the_management_key_is_changed_with_these_bytes() {
    let mut host = Fake::new(
        &["CHANGE-MANAGEMENT-KEY", OLD, NEW, NEW],
        &[OK, EIGHT, OK, OK],
    );
    let result = go(&["access", "change-management-key"], &mut host);
    assert_eq!(result.as_deref(), Ok("the management key is changed"));
    let mut change = vec![0x00, 0x08, 0x00, 0x00, 0x24];
    change.extend(counting(0x7b, 0x00));
    change.extend(counting(0x7b, 0x10));
    assert_eq!(
        host.sent(),
        [SELECT.to_vec(), TRIES.to_vec(), SELECT.to_vec(), change]
    );
    no_secret(&host, &result);
}

#[test]
fn a_refusal_is_explained_and_not_sent_again() {
    for (word, says) in [
        ([0x63, 0xc5], "wrong management key, 5 tries left"),
        ([0x63, 0xc0], "now blocked"),
        ([0x69, 0x83], "already exists"),
        ([0x6a, 0x84], "no space"),
        ([0x6a, 0x80], "wrong syntax"),
        ([0x69, 0x82], "6982"),
    ] {
        let mut host = Fake::new(&add_typed(), &[OK, OK, EIGHT, OK, &word, OK]);
        let result = go(&["credentials", "symmetric", "xy"], &mut host);
        let error = result.clone().unwrap_err();
        assert!(error.contains(says), "{error}");
        assert_eq!(host.sent().len(), 5, "{error}");
        no_secret(&host, &result);
    }
    // The page's 6983 is about adding; it says nothing of a key change.
    let mut host = Fake::new(
        &["CHANGE-MANAGEMENT-KEY", OLD, NEW, NEW],
        &[OK, EIGHT, OK, &[0x69, 0x83]],
    );
    let error = go(&["access", "change-management-key"], &mut host).unwrap_err();
    assert!(!error.contains("exists"), "{error}");
}

#[test]
fn a_blocked_management_key_is_not_asked_for() {
    let blocked: &[u8] = &[0x00, 0x90, 0x00];
    for (words, typed, answers) in [
        (
            &["credentials", "symmetric", "xy"][..],
            &add_typed()[..],
            &[OK, ONE, blocked][..],
        ),
        (
            &["credentials", "delete", "abc"],
            &["DELETE-CREDENTIAL", OLD],
            &[OK, ONE, blocked],
        ),
        (
            &["access", "change-management-key"],
            &["CHANGE-MANAGEMENT-KEY", OLD, NEW, NEW],
            &[OK, blocked],
        ),
    ] {
        let mut host = Fake::new(typed, answers);
        let error = go(words, &mut host).unwrap_err();
        assert!(error.contains("blocked"), "{error}");
        assert_eq!(host.sent().len(), answers.len(), "{words:?}");
        assert!(host.typed.contains(&OLD.to_owned()), "{words:?}");
    }
}

#[test]
fn a_label_that_is_there_or_missing_stops_before_the_key() {
    let mut host = Fake::new(&add_typed(), &[OK, ONE, EIGHT]);
    let error = go(&["credentials", "symmetric", "abc"], &mut host).unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(host.sent(), [SELECT.to_vec(), LIST.to_vec()]);
    let mut host = Fake::new(&["DELETE-CREDENTIAL", OLD], &[OK, ONE, EIGHT]);
    let error = go(&["credentials", "delete", "abd"], &mut host).unwrap_err();
    assert!(error.contains("no credential"), "{error}");
    assert_eq!(host.sent(), [SELECT.to_vec(), LIST.to_vec()]);
    assert_eq!(host.typed.len(), 2);
}

#[test]
fn what_is_not_a_command_line_or_a_label_opens_nothing() {
    let long = "x".repeat(65);
    for words in [
        &["reset", "now"][..],
        &["credentials"],
        &["credentials", "add", "a"],
        &["credentials", "derive", "a"],
        &["credentials", "generate", "a"],
        &["credentials", "symmetric"],
        &["credentials", "symmetric", "--touch"],
        &["credentials", "symmetric", ""],
        &["credentials", "symmetric", &long],
        &["credentials", "symmetric", "a\u{1b}"],
        &["credentials", "symmetric", "a", "--force"],
        &["credentials", "delete", &long],
        &["credentials", "delete", "(escaped) a"],
        &["access", "change-management-key", "--generate"],
    ] {
        let mut host = Fake::new(&["ADD-CREDENTIAL", "DELETE-CREDENTIAL"], &[OK]);
        go(words, &mut host).unwrap_err();
        assert!(!host.opened() && host.sent().is_empty(), "{words:?}");
    }
    // No reader, no command.
    for words in [
        &["hsmauth", "info"][..],
        &["hsmauth", "reset"],
        &["hsmauth", "info", "--reader", ""],
    ] {
        let mut host = Fake::new(&["ERASE-HSMAUTH"], &[OK]);
        run(words, &mut host).unwrap_err();
        assert!(!host.opened(), "{words:?}");
    }
}

#[test]
fn a_write_without_its_word_sends_nothing_that_writes() {
    for words in [
        &["reset"][..],
        &["credentials", "symmetric", "xy"],
        &["access", "change-management-key"],
    ] {
        for typed in [&["yes"][..], &[]] {
            let mut host = Fake::new(typed, &[OK]);
            go(words, &mut host).unwrap_err();
            assert!(!host.opened(), "{words:?}");
        }
    }
    // `delete` shows what it found first, so it has read and no more.
    let mut host = Fake::new(&["yes", OLD], &[OK, ONE, EIGHT, OK, OK]);
    go(&["credentials", "delete", "abc"], &mut host).unwrap_err();
    assert_eq!(
        host.sent(),
        [SELECT.to_vec(), LIST.to_vec(), TRIES.to_vec()]
    );
}

#[test]
fn a_secret_that_is_not_right_is_not_sent() {
    let short = &OLD[..30];
    let added = [OK, ONE, EIGHT, OK, OK];
    for at in 1..6 {
        let mut typed = add_typed();
        typed[at] = short;
        let mut host = Fake::new(&typed, &added);
        let result = go(&["credentials", "symmetric", "xy"], &mut host);
        assert!(result.is_err(), "{at}");
        assert_eq!(host.sent().len(), 3, "{at}");
        no_secret(&host, &result);
    }
    // Two passwords that differ.
    let mut typed = add_typed();
    typed[5] = NEW;
    let mut host = Fake::new(&typed, &added);
    go(&["credentials", "symmetric", "xy"], &mut host).unwrap_err();
    assert_eq!(host.sent().len(), 3);
    for typed in [
        ["CHANGE-MANAGEMENT-KEY", "password", NEW, NEW],
        ["CHANGE-MANAGEMENT-KEY", OLD, short, short],
        ["CHANGE-MANAGEMENT-KEY", OLD, NEW, OLD],
    ] {
        let mut host = Fake::new(&typed, &[OK, EIGHT, OK, OK]);
        go(&["access", "change-management-key"], &mut host).unwrap_err();
        assert_eq!(host.sent().len(), 2, "{typed:?}");
    }
}
