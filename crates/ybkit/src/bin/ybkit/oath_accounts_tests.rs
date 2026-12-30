//! `oath accounts add`, `delete` and `rename` over a fake terminal and card. Nothing real is
//! opened. The secrets are the test strings of `RFC 4648` §10.

use std::collections::VecDeque;

use super::{base32, run, to_base32};
use crate::admin::Host;
use crate::pcsc::Transmit;

#[derive(Default)]
struct Fake {
    said: Vec<String>,
    typed: VecDeque<String>,
    answers: VecDeque<Vec<u8>>,
    opened: Vec<String>,
    sent: Vec<Vec<u8>>,
    /// How many connections had been made at each line read.
    asked: Vec<usize>,
}

struct Card<'a>(&'a mut Fake);

impl Transmit for Card<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        self.0.sent.push(command.to_vec());
        self.0
            .answers
            .pop_front()
            .ok_or_else(|| "the fake card has no answer".to_owned())
    }
}

impl Host for Fake {
    type Hid = std::io::Cursor<Vec<u8>>;

    fn say(&mut self, line: &str) {
        self.said.push(line.to_owned());
    }

    fn input_visible(&self) -> bool {
        false
    }

    fn read_line(&mut self) -> Result<String, String> {
        self.asked.push(self.opened.len());
        self.typed.pop_front().ok_or_else(|| "ended".to_owned())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        panic!("the reader is named")
    }

    fn with_card(
        &mut self,
        reader: &str,
        session: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        self.opened.push(reader.to_owned());
        session(&mut Card(self))
    }

    fn now(&self) -> u64 {
        0
    }

    fn random(&mut self, buffer: &mut [u8]) -> Result<(), String> {
        buffer.fill(0x11);
        Ok(())
    }

    fn open_hid(&mut self, _: &str) -> Result<Self::Hid, String> {
        panic!("OATH opens no HID device")
    }
}

const OK: &[u8] = &[0x90, 0x00];
const SELECT: &[u8] = &[0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1];
const LIST: &[u8] = &[0, 0xa1, 0, 0];

/// The answer to `SELECT` for an applet of the version given, without a password.
fn selected(version: [u8; 3]) -> Vec<u8> {
    let [major, minor, patch] = version;
    vec![0x79, 3, major, minor, patch, 0x71, 1, 7, 0x90, 0x00]
}

/// A `LIST` answer.
fn listed(names: &[&str]) -> Vec<u8> {
    let mut data = Vec::new();
    for name in names {
        data.extend([0x72, u8::try_from(name.len()).unwrap() + 1, 0x21]);
        data.extend(name.as_bytes());
    }
    data.extend(OK);
    data
}

fn command(ins: u8, data: &[&[u8]]) -> Vec<u8> {
    let data = data.concat();
    let mut bytes = vec![0, ins, 0, 0, u8::try_from(data.len()).unwrap()];
    bytes.extend(data);
    bytes
}

fn entry(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, u8::try_from(value.len()).unwrap()];
    bytes.extend(value);
    bytes
}

fn fake(typed: &[&str], answers: &[Vec<u8>]) -> Fake {
    Fake {
        typed: typed.iter().map(|&line| line.to_owned()).collect(),
        answers: answers.iter().cloned().collect(),
        ..Fake::default()
    }
}

fn go(words: &str, fake: &mut Fake) -> Result<String, String> {
    let words: Vec<&str> = words.split(' ').collect();
    run(&words, fake)
}

const FIVE: [u8; 3] = [5, 7, 4];
/// `foobar`, padded to the 14 bytes of the manual.
const KEY: &[u8] = b"foobar\0\0\0\0\0\0\0\0";

#[test]
fn base32_follows_the_vectors() {
    for (text, bytes) in [
        ("", ""),
        ("MY======", "f"),
        ("MZXQ====", "fo"),
        ("MZXW6===", "foo"),
        ("MZXW6YQ=", "foob"),
        ("MZXW6YTB", "fooba"),
        ("MZXW6YTBOI======", "foobar"),
        ("mzxw 6ytb oi", "foobar"),
    ] {
        assert_eq!(
            base32(text).as_deref().map(Vec::as_slice),
            Some(bytes.as_bytes()),
            "{text}"
        );
    }
    // A length no bytes give, a digit outside the alphabet, spare bits set, wrong padding.
    for text in ["M", "MZX", "MZXW6Y", "M1======", "MZ======", "MY=", "=MY"] {
        assert!(base32(text).is_none(), "{text}");
    }
}

#[test]
fn base32_writes_the_vectors() {
    for (bytes, text) in [
        ("", ""),
        ("f", "MY======"),
        ("fo", "MZXQ===="),
        ("foo", "MZXW6==="),
        ("foob", "MZXW6YQ="),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI======"),
    ] {
        assert_eq!(to_base32(bytes.as_bytes()).as_str(), text);
    }
}

#[test]
fn a_generated_secret_is_written_and_shown_only_when_taken() {
    // The fake's random bytes are all `11`; the text is their Base32.
    for (words, type_byte, length, shown) in [
        (
            "add a --generate --reader r",
            0x21,
            20,
            "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIR",
        ),
        (
            "add a --generate --algorithm sha256 --reader r",
            0x22,
            32,
            "CEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIQ====",
        ),
    ] {
        let put = command(
            0x01,
            &[
                &entry(0x71, b"a"),
                &entry(0x73, &[&[type_byte, 6][..], &vec![0x11; length]].concat()),
            ],
        );
        let mut card = fake(&[], &[selected(FIVE), listed(&[]), OK.to_vec()]);
        let said = go(words, &mut card).unwrap();
        assert!(said.ends_with(shown), "{said}");
        assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec(), put]);
        assert_eq!(card.asked, [] as [usize; 0]);

        let full = vec![0x6a, 0x84];
        let mut card = fake(&[], &[selected(FIVE), listed(&[]), full]);
        let error = go(words, &mut card).unwrap_err();
        assert!(!error.contains("CEIR"), "{error}");
    }
}

#[test]
fn add_lists_then_puts_once() {
    let mut card = fake(
        &["MZXW6YTBOI"],
        &[selected(FIVE), listed(&["other"]), OK.to_vec()],
    );
    let said = go("add alice --issuer Example --reader r", &mut card).unwrap();
    assert_eq!(said, "added Example:alice");
    let put = command(
        0x01,
        &[
            &entry(0x71, b"Example:alice"),
            &entry(0x73, &[&[0x21, 6], KEY].concat()),
        ],
    );
    assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec(), put]);
    assert_eq!(card.opened, ["r"]);
    assert!(!card.said.iter().any(|line| line.contains("MZXW")));
}

#[test]
fn add_with_options_names_the_period_and_the_properties() {
    let mut card = fake(
        &["OVERWRITE-OATH", "MZXW6YTBOI"],
        &[selected(FIVE), OK.to_vec()],
    );
    go(
        "add bob --reader r --period 60 --algorithm sha256 --digits 8 --touch --force",
        &mut card,
    )
    .unwrap();
    let put = command(
        0x01,
        &[
            &entry(0x71, b"60/bob"),
            &entry(0x73, &[&[0x22, 8], KEY].concat()),
            &[0x78, 0x02],
        ],
    );
    assert_eq!(card.sent, [SELECT.to_vec(), put]);

    let mut card = fake(&["MZXW6YTBOI"], &[selected(FIVE), listed(&[]), OK.to_vec()]);
    go("add carol --oath-type hotp --reader r", &mut card).unwrap();
    assert_eq!(card.sent[2][14..16], [0x11, 6]);
}

#[test]
fn add_does_not_overwrite_without_force() {
    let mut card = fake(&["MZXW6YTBOI"], &[selected(FIVE), listed(&["alice"])]);
    let error = go("add alice --reader r", &mut card).unwrap_err();
    assert!(error.contains("--force"), "{error}");
    assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec()]);
}

#[test]
fn delete_sends_the_name() {
    let mut card = fake(&["DELETE-OATH"], &[selected(FIVE), OK.to_vec()]);
    go("delete Example:alice --reader r", &mut card).unwrap();
    let delete = command(0x02, &[&entry(0x71, b"Example:alice")]);
    assert_eq!(card.sent, [SELECT.to_vec(), delete]);

    let mut card = fake(&["DELETE-OATH"], &[selected(FIVE), vec![0x69, 0x84]]);
    let error = go("delete nobody --reader r", &mut card).unwrap_err();
    assert!(error.contains("no such account"), "{error}");
}

#[test]
fn rename_checks_both_names_and_sends_once() {
    let mut card = fake(
        &["RENAME-OATH"],
        &[selected(FIVE), listed(&["a"]), OK.to_vec()],
    );
    go("rename a b --reader r", &mut card).unwrap();
    let rename = command(0x05, &[&entry(0x71, b"a"), &entry(0x71, b"b")]);
    assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec(), rename]);

    for held in [&["c"][..], &["a", "b"]] {
        let mut card = fake(&["RENAME-OATH"], &[selected(FIVE), listed(held)]);
        go("rename a b --reader r", &mut card).unwrap_err();
        assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec()]);
    }
}

#[test]
fn an_old_applet_stops_after_select() {
    for (words, typed, version, why) in [
        ("rename a b --reader r", "RENAME-OATH", [5, 2, 9], "5.3.0"),
        ("add a --touch --reader r", "MZXW6YTBOI", [4, 2, 3], "4.2.4"),
        (
            "add a --algorithm sha512 --reader r",
            "MZXW6YTBOI",
            [4, 3, 0],
            "4.3.1",
        ),
    ] {
        let mut card = fake(&[typed], &[selected(version)]);
        let error = go(words, &mut card).unwrap_err();
        assert!(error.contains(why), "{words}: {error}");
        assert_eq!(card.sent, [SELECT.to_vec()], "{words}");
    }
}

// The password, the name `ABCDEFGH`, both challenges and the two `HMAC-SHA1` values are those of
// `secret_tests`, computed outside this program.
const ANSWER: [u8; 20] = [
    0x16, 0x2e, 0x17, 0xb2, 0xe8, 0x3e, 0x89, 0x71, 0x1e, 0x15, 0xa9, 0xe7, 0x4f, 0x17, 0xaa, 0xbe,
    0xb0, 0x45, 0x2e, 0xca,
];
const PROOF: [u8; 20] = [
    0x6e, 0xe5, 0x45, 0x72, 0x81, 0x3b, 0xe0, 0x64, 0xae, 0xe5, 0x1c, 0x1b, 0x7b, 0x9f, 0x14, 0x4f,
    0xb8, 0xfe, 0x0a, 0xd6,
];

/// The answer to `SELECT` of an applet with a password.
fn locked() -> Vec<u8> {
    let mut answer = vec![0x79, 3, 5, 7, 4, 0x71, 8];
    answer.extend(b"ABCDEFGH");
    answer.extend([0x74, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x90, 0x00]);
    answer
}

fn proved(proof: [u8; 20]) -> Vec<u8> {
    [&[0x75, 20][..], &proof, OK].concat()
}

/// `SELECT` on each connection, then `VALIDATE`.
fn unlock() -> [Vec<u8>; 3] {
    let validate = command(0xa3, &[&entry(0x75, &ANSWER), &entry(0x74, &[0x11; 8])]);
    [SELECT.to_vec(), SELECT.to_vec(), validate]
}

#[test]
fn a_protected_application_is_unlocked_before_each_write() {
    let put = command(
        0x01,
        &[
            &entry(0x71, b"alice"),
            &entry(0x73, &[&[0x21, 6], KEY].concat()),
        ],
    );
    let delete = command(0x02, &[&entry(0x71, b"a")]);
    let rename = command(0x05, &[&entry(0x71, b"a"), &entry(0x71, b"b")]);
    for (words, typed, list, write) in [
        ("add alice --reader r", "MZXW6YTBOI", Some(listed(&[])), put),
        ("delete a --reader r", "DELETE-OATH", None, delete),
        (
            "rename a b --reader r",
            "RENAME-OATH",
            Some(listed(&["a"])),
            rename,
        ),
    ] {
        let mut answers = vec![locked(), locked(), proved(PROOF)];
        let mut expected = unlock().to_vec();
        if let Some(list) = list {
            answers.push(list);
            expected.push(LIST.to_vec());
        }
        answers.push(OK.to_vec());
        expected.push(write);
        let mut card = fake(&[typed, "sesame-old"], &answers);
        go(words, &mut card).unwrap();
        assert_eq!(card.sent, expected, "{words}");
        // The word or secret before any connection, the password between the two.
        assert_eq!(card.asked, [0, 1], "{words}");
        assert!(!card.said.iter().any(|line| line.contains("sesame")));
    }
}

#[test]
fn a_wrong_password_sends_no_write() {
    let mut other = PROOF;
    other[0] ^= 1;
    for (words, typed) in [
        ("add alice --reader r", "MZXW6YTBOI"),
        ("add alice --reader r --force", "OVERWRITE-OATH"),
        ("delete a --reader r", "DELETE-OATH"),
        ("rename a b --reader r", "RENAME-OATH"),
    ] {
        // The card refuses the password, or does not prove that it has the same key.
        for (answer, why) in [
            (vec![0x6a, 0x80], "probably wrong"),
            (proved(other), "did not prove"),
        ] {
            let mut typed = vec![typed];
            if words.ends_with("--force") {
                typed.push("MZXW6YTBOI");
            }
            typed.push("sesame-old");
            let mut card = fake(&typed, &[locked(), locked(), answer, OK.to_vec()]);
            let error = go(words, &mut card).unwrap_err();
            assert!(error.contains(why), "{words}: {error}");
            assert_eq!(card.sent, unlock(), "{words}");
            assert!(!error.contains("sesame"));
        }
    }
}

#[test]
fn refusals_before_the_card_is_opened() {
    let long = "x".repeat(65);
    let long = format!("add {long} --reader r");
    for (words, typed) in [
        ("add alice", &[][..]),
        ("add alice MZXW6YTBOI --reader r", &[]),
        ("add alice --secret MZXW6YTBOI --reader r", &[]),
        ("add alice --reader r", &["MZXW6YT1"]),
        ("add alice --reader r", &[""]),
        ("add alice --reader r --force", &["yes"]),
        ("add alice --reader r --digits 5", &["MZXW6YTBOI"]),
        ("add alice --reader r --period 0", &["MZXW6YTBOI"]),
        (
            "add alice --reader r --oath-type hotp --period 60",
            &["MZXW6YTBOI"],
        ),
        ("add alice --reader r --issuer a:b", &["MZXW6YTBOI"]),
        ("add 12/alice --reader r", &["MZXW6YTBOI"]),
        (&long, &["MZXW6YTBOI"]),
        ("delete alice --reader r", &["yes"]),
        ("delete alice --reader r --force", &[]),
        ("rename 60/a b --reader r", &["RENAME-OATH"]),
    ] {
        let mut card = fake(typed, &[]);
        let error = go(words, &mut card).unwrap_err();
        assert!(card.opened.is_empty(), "{words}: {error}");
        assert!(!error.contains("MZXW"), "{words}: {error}");
    }
}

/// Quotes and a backslash, then the two names that once were listed alike: a backslash and `n`,
/// and a line feed.
const ODD: [&str; 3] = ["a\"b'c", "a\\nb", "a\nb"];

#[test]
fn a_printable_name_is_shown_and_deleted_exactly_as_it_is() {
    for name in &ODD[..2] {
        let mut card = fake(&["DELETE-OATH"], &[selected(FIVE), OK.to_vec()]);
        let text = run(&["delete", name, "--reader", "r"], &mut card).unwrap();
        assert_eq!(text, format!("deleted {name}"));
        let asked = format!("account {name} and its secret");
        assert!(
            card.said.iter().any(|line| line.contains(&asked)),
            "{:?}",
            card.said
        );
        assert_eq!(
            card.sent[1],
            command(0x02, &[&entry(0x71, name.as_bytes())])
        );
    }
}

#[test]
fn a_name_that_cannot_be_typed_is_marked_and_nothing_acts_on_it() {
    let listed = crate::names::shown(ODD[2].as_bytes());
    assert_eq!(listed, "(escaped) a\\nb");
    assert_ne!(listed, crate::names::shown(ODD[1].as_bytes()));
    for words in [
        &["delete", ODD[2]][..],
        &["delete", &listed],
        &["rename", ODD[2], "new"],
        &["rename", &listed, "new"],
        &["rename", "old", ODD[2]],
        &["add", ODD[2], "--generate"],
        &["add", &listed, "--generate"],
    ] {
        let words = [words, &["--reader", "r"]].concat();
        let mut card = fake(&["DELETE-OATH"], &[]);
        let error = run(&words, &mut card).unwrap_err();
        assert!(error.contains("nothing was sent"), "{words:?}: {error}");
        assert_eq!((card.opened.len(), card.said.len()), (0, 0), "{words:?}");
    }
}

#[test]
fn an_option_without_its_value_does_not_take_the_next_flag() {
    for words in [
        "add a --issuer --touch --generate --reader r",
        "add a --generate --reader --force",
        "add a --generate --period --touch --reader r",
    ] {
        let mut card = fake(&[], &[]);
        let error = go(words, &mut card).unwrap_err();
        assert!(error.starts_with("usage:"), "{words}: {error}");
        assert_eq!(card.opened.len(), 0, "{words}");
    }
}

/// The secret of `yubico:oath-uri-format§Examples`, and its ten bytes.
const URI_SECRET: &str = "JBSWY3DPEHPK3PXP";
const URI_KEY: &[u8] = b"Hello!\xde\xad\xbe\xef\0\0\0\0";

#[test]
fn a_uri_is_written_as_its_fields_say() {
    for (uri, name, type_byte, digits) in [
        (
            "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            "Example:alice@google.com",
            0x21,
            6,
        ),
        (
            "otpauth://totp/ACME%20Co%3A%20john?issuer=ACME%20Co&secret=JBSWY3DPEHPK3PXP\
             &algorithm=SHA256&digits=8&period=60",
            "60/ACME Co:john",
            0x22,
            8,
        ),
        (
            "otpauth://hotp/john?secret=JBSWY3DPEHPK3PXP&counter=0&algorithm=SHA512&digits=7",
            "john",
            0x13,
            7,
        ),
        (
            "otpauth://totp/john?secret=JBSWY3DPEHPK3PXP&issuer=Other",
            "Other:john",
            0x21,
            6,
        ),
    ] {
        let put = command(
            0x01,
            &[
                &entry(0x71, name.as_bytes()),
                &entry(0x73, &[&[type_byte, digits][..], URI_KEY].concat()),
            ],
        );
        let mut card = fake(&[uri], &[selected(FIVE), listed(&[]), OK.to_vec()]);
        let said = go("add --uri --reader r", &mut card).unwrap();
        assert_eq!(card.sent, [SELECT.to_vec(), LIST.to_vec(), put], "{uri}");
        assert_eq!(card.asked, [0]);
        let shown = format!("{said}\n{}", card.said.join("\n"));
        assert!(!shown.contains(URI_SECRET), "{shown}");
    }
}

#[test]
fn a_uri_that_overwrites_is_confirmed_after_it_is_read() {
    let uri = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP";
    let mut card = fake(&[uri, "OVERWRITE-OATH"], &[selected(FIVE), OK.to_vec()]);
    go("add --uri --force --reader r", &mut card).unwrap();
    assert_eq!(card.sent.len(), 2);
    let mut card = fake(&[uri, "no"], &[]);
    go("add --uri --force --reader r", &mut card).unwrap_err();
    assert_eq!(card.opened.len(), 0);
}

#[test]
fn a_uri_that_cannot_be_taken_whole_sends_nothing() {
    for query in [
        "totp/a",
        "totp/a?",
        "totp/a?secret=",
        "totp/a?secret=JBSWY3DPEHPK3PX1",
        "totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
        "totp/a?secret=JBSWY3DPEHPK3PXP&image=x",
        "totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        "totp/a?secret=JBSWY3DPEHPK3PXP&digits=9",
        "totp/a?secret=JBSWY3DPEHPK3PXP&period=0",
        "totp/a?secret=JBSWY3DPEHPK3PXP&counter=0",
        "totp/a?secret=JBSWY3DPEHPK3PXP#x",
        "totp/x:a?secret=JBSWY3DPEHPK3PXP&issuer=y",
        "totp/x:a:b?secret=JBSWY3DPEHPK3PXP",
        "totp/:a?secret=JBSWY3DPEHPK3PXP",
        "totp/?secret=JBSWY3DPEHPK3PXP",
        "totp/a%2?secret=JBSWY3DPEHPK3PXP",
        "totp/a%ff?secret=JBSWY3DPEHPK3PXP",
        "totp/a%09b?secret=JBSWY3DPEHPK3PXP",
        "motp/a?secret=JBSWY3DPEHPK3PXP",
        "hotp/a?secret=JBSWY3DPEHPK3PXP",
        "hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1",
        "hotp/a?secret=JBSWY3DPEHPK3PXP&counter=0&period=30",
    ] {
        let uri = format!("otpauth://{query}");
        let mut card = fake(&[&uri], &[]);
        let error = go("add --uri --reader r", &mut card).unwrap_err();
        assert!(card.opened.is_empty(), "{query}");
        assert!(!error.contains("JBSWY"), "{query}: {error}");
    }
    for line in [
        "add a --uri --reader r",
        "add --uri --issuer x --reader r",
        "add --uri --generate --reader r",
        "add --uri --digits 6 --reader r",
        "add --reader r",
        "delete a --uri --reader r",
        "add otpauth://totp/a?secret=JBSWY3DPEHPK3PXP --reader r",
    ] {
        let mut card = fake(&["otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"], &[]);
        let error = go(line, &mut card).unwrap_err();
        assert!(card.opened.is_empty(), "{line}");
        assert!(!error.contains("secret=JBSWY"), "{line}: {error}");
    }
}
