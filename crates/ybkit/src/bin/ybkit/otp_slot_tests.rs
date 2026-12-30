//! `otp delete`, `swap`, `settings`, `ndef` and the access code options, over the fake terminal and
//! card. The bytes are written out from the pages; the codes are invented.

use super::Fake;
use crate::admin::run;

const OK: &[u8] = &[0x90, 0x00];
const SELECT: [u8; 13] = [
    0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01,
];
const READ_STATUS: [u8; 4] = [0x00, 0x03, 0x00, 0x00];
const OLD: &str = "a1a2a3a4a5a6";
const OLD_BYTES: [u8; 6] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6];
const NEW: &str = "b1b2b3b4b5b6";
const NEW_BYTES: [u8; 6] = [0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6];
const KEY: &str = "0102030405060708090a0b0c0d0e0f1011121314";

fn status(version: [u8; 3], sequence: u8) -> Vec<u8> {
    let [major, minor, patch] = version;
    vec![major, minor, patch, sequence, 5, 0, 0x90, 0x00]
}

fn key(version: [u8; 3], typed: &[&str]) -> Fake {
    Fake::new(typed, &[OK, &status(version, 4), &status(version, 5)])
}

fn go(words: &str, fake: &mut Fake) -> Result<String, String> {
    let mut words: Vec<&str> = words.split(' ').collect();
    words.extend(["--reader", "R"]);
    run(&words, fake)
}

/// `00 01 p1 00`, then the 52 bytes, then the present code if there is one.
fn slot_command(p1: u8, config: [u8; 52], present: Option<[u8; 6]>) -> Vec<u8> {
    let length = if present.is_some() { 58 } else { 52 };
    let mut command = vec![0, 1, p1, 0, length];
    command.extend(config);
    command.extend(present.iter().flatten());
    command
}

/// A configuration with no secret: the access code, the three flag bytes and the `CRC`.
fn flags(code: [u8; 6], ext: u8, ticket: u8, config: u8) -> [u8; 52] {
    let mut body = [0; 50];
    body[38..44].copy_from_slice(&code);
    body[45] = ext;
    body[46] = ticket;
    body[47] = config;
    let mut all = [0; 52];
    all[..50].copy_from_slice(&body);
    all[50..].copy_from_slice(&ybkit::otp::config::crc(&body));
    all
}

fn one_write(words: &str, typed: &[&str], expected: Vec<u8>) -> String {
    let mut host = key([5, 7, 4], typed);
    let text = go(words, &mut host).unwrap_or_else(|error| panic!("{words}: {error}"));
    assert_eq!(
        host.sent(),
        [SELECT.to_vec(), READ_STATUS.to_vec(), expected],
        "{words}"
    );
    assert!(host.asked_before_opening(), "{words}");
    assert!(text.contains("sequence 4 -> 5"), "{text}");
    let shown = format!("{text}\n{}", host.said.join("\n"));
    assert!(!shown.contains(OLD) && !shown.contains(NEW), "{shown}");
    assert!(host.typed.is_empty(), "{words}");
    shown
}

#[test]
fn delete_writes_an_empty_configuration() {
    for (slot, p1) in [("1", 1), ("2", 3)] {
        let word = format!("DELETE-SLOT-{slot}");
        let words = format!("otp delete {slot}");
        one_write(&words, &[&word], slot_command(p1, [0; 52], None));
        one_write(
            &format!("{words} --access-code"),
            &[&word, OLD],
            slot_command(p1, [0; 52], Some(OLD_BYTES)),
        );
    }
}

#[test]
fn swap_sends_the_page_s_four_bytes() {
    one_write("otp swap", &["SWAP-SLOTS"], vec![0, 1, 6, 0]);
}

#[test]
fn settings_update_the_flags_and_the_code() {
    // Serial through the API and updates allowed; Enter.
    one_write(
        "otp settings 1",
        &["UPDATE-SLOT-1"],
        slot_command(4, flags([0; 6], 0x24, 0x20, 0), None),
    );
    let shown = one_write(
        "otp settings 2 --no-enter --pacing-10ms --pacing-20ms --use-numeric-keypad \
         --fast-trigger --invert-led --serial-usb-visible --serial-button-visible",
        &["UPDATE-SLOT-2"],
        slot_command(5, flags([0; 6], 0xbf, 0, 0x0c), None),
    );
    assert!(shown.contains("CHALLENGE-RESPONSE"), "{shown}");
    // A code that is only presented is written back.
    one_write(
        "otp settings 1 --access-code",
        &["UPDATE-SLOT-1", "LOCK-SLOT-1", OLD, OLD],
        slot_command(4, flags(OLD_BYTES, 0x24, 0x20, 0), Some(OLD_BYTES)),
    );
    one_write(
        "otp settings 1 --access-code --new-access-code",
        &["UPDATE-SLOT-1", "LOCK-SLOT-1", OLD, NEW, NEW],
        slot_command(4, flags(NEW_BYTES, 0x24, 0x20, 0), Some(OLD_BYTES)),
    );
    one_write(
        "otp settings 1 --new-access-code",
        &["UPDATE-SLOT-1", "LOCK-SLOT-1", NEW, NEW],
        slot_command(4, flags(NEW_BYTES, 0x24, 0x20, 0), None),
    );
    one_write(
        "otp settings 1 --access-code --delete-access-code",
        &["UPDATE-SLOT-1", OLD],
        slot_command(4, flags([0; 6], 0x24, 0x20, 0), Some(OLD_BYTES)),
    );
}

#[test]
fn a_write_to_a_protected_slot_presents_its_code() {
    // `OATH-HOTP`: the key and the first four bytes of the identity.
    let hotp = |code: [u8; 6]| {
        let mut body = [0; 50];
        body[16..20].copy_from_slice(&[17, 18, 19, 20]);
        for (at, byte) in (1..=16).enumerate() {
            body[22 + at] = byte;
        }
        body[38..44].copy_from_slice(&code);
        body[45..47].copy_from_slice(&[0x04, 0x60]);
        let mut all = [0; 52];
        all[..50].copy_from_slice(&body);
        all[50..].copy_from_slice(&ybkit::otp::config::crc(&body));
        all
    };
    one_write(
        "otp hotp 1 --access-code",
        &["OVERWRITE-SLOT-1", "LOCK-SLOT-1", KEY, OLD, OLD],
        slot_command(1, hotp(OLD_BYTES), Some(OLD_BYTES)),
    );
    one_write(
        "otp hotp 1 --access-code --new-access-code",
        &["OVERWRITE-SLOT-1", "LOCK-SLOT-1", KEY, OLD, NEW, NEW],
        slot_command(1, hotp(NEW_BYTES), Some(OLD_BYTES)),
    );
    one_write(
        "otp hotp 2 --access-code --delete-access-code",
        &["OVERWRITE-SLOT-2", KEY, OLD],
        slot_command(3, hotp([0; 6]), Some(OLD_BYTES)),
    );
}

#[test]
fn ndef_sends_the_record_of_the_pages() {
    for (slot, p1, prefix, identifier, rest) in [
        // `otp-read-ndef§Examples`: `04`, then `my.yubico.com/yk/#`.
        (
            "1",
            8,
            "https://my.yubico.com/yk/#",
            0x04,
            "my.yubico.com/yk/#",
        ),
        ("2", 9, "https://www.example.com/", 0x02, "example.com/"),
    ] {
        let mut expected = vec![0, 1, p1, 0, 62, u8::try_from(rest.len()).unwrap() + 1, 0x55];
        expected.push(identifier);
        expected.extend(rest.as_bytes());
        expected.resize(5 + 62, 0);
        one_write(
            &format!("otp ndef {slot} --prefix {prefix}"),
            &["SET-NDEF"],
            expected,
        );
    }
    let longest = format!("otp ndef 1 --prefix https://{}", "a".repeat(53));
    let mut host = key([5, 7, 4], &["SET-NDEF"]);
    go(&longest, &mut host).unwrap();
    assert_eq!(host.sent()[2][5], 54);
    assert_eq!(host.sent()[2].len(), 67);
}

#[test]
fn a_refused_line_opens_nothing() {
    let long = format!("otp ndef 1 --prefix https://{}", "a".repeat(54));
    for (words, typed) in [
        ("otp delete 1", &["DELETE-SLOT-2"][..]),
        ("otp delete 1", &[]),
        ("otp delete 3", &["DELETE-SLOT-3"]),
        (
            "otp delete 1 --new-access-code",
            &["DELETE-SLOT-1", NEW, NEW],
        ),
        (
            "otp delete 1 --access-code",
            &["DELETE-SLOT-1", "000000000000"],
        ),
        ("otp delete 1 --access-code", &["DELETE-SLOT-1", "a1a2"]),
        ("otp swap", &["yes"]),
        ("otp swap 1", &["SWAP-SLOTS"]),
        ("otp settings 1", &["OVERWRITE-SLOT-1"]),
        ("otp settings 1 --delete-access-code", &["UPDATE-SLOT-1"]),
        (
            "otp settings 1 --access-code --new-access-code --delete-access-code",
            &["UPDATE-SLOT-1"],
        ),
        // A kept code mistyped, or the lock not confirmed.
        (
            "otp settings 1 --access-code",
            &["UPDATE-SLOT-1", "LOCK-SLOT-1", OLD, NEW],
        ),
        (
            "otp settings 1 --access-code",
            &["UPDATE-SLOT-1", "no", OLD, OLD],
        ),
        (
            "otp hotp 1 --access-code",
            &["OVERWRITE-SLOT-1", "LOCK-SLOT-1", KEY, OLD, NEW],
        ),
        (
            "otp hotp 1 --delete-access-code",
            &["OVERWRITE-SLOT-1", KEY],
        ),
        ("otp calculate 1 --access-code --challenge 01", &[]),
        ("otp ndef 1", &["SET-NDEF"]),
        ("otp ndef 1 --prefix http://example.com/", &["SET-NDEF"]),
        ("otp ndef 1 --prefix https://", &["SET-NDEF"]),
        ("otp ndef 1 --prefix https://a", &["yes"]),
        (long.as_str(), &["SET-NDEF"]),
    ] {
        let mut host = key([5, 7, 4], typed);
        let error = go(words, &mut host).unwrap_err();
        assert!(
            !host.opened() && host.sent().is_empty(),
            "{words} {typed:?}"
        );
        assert!(!error.contains(OLD) && !error.contains(NEW), "{error}");
    }
}

#[test]
fn a_key_that_is_too_old_or_new_is_not_written() {
    for (words, word, version) in [
        ("otp swap", "SWAP-SLOTS", [2, 3, 1]),
        ("otp settings 1", "UPDATE-SLOT-1", [2, 2, 9]),
        ("otp ndef 1 --prefix https://a", "SET-NDEF", [2, 4, 0]),
        ("otp ndef 1 --prefix https://a", "SET-NDEF", [4, 3, 7]),
    ] {
        let mut host = key(version, &[word]);
        let error = go(words, &mut host).unwrap_err();
        assert!(error.contains("nothing was written"), "{error}");
        assert_eq!(host.sent(), [SELECT.to_vec(), READ_STATUS.to_vec()]);
    }
    for (words, word, version) in [
        ("otp swap", "SWAP-SLOTS", [2, 3, 2]),
        ("otp ndef 1 --prefix https://a", "SET-NDEF", [3, 0, 0]),
    ] {
        go(words, &mut key(version, &[word])).unwrap();
    }
}

#[test]
fn nothing_is_reported_without_a_new_sequence() {
    for (words, word) in [
        ("otp delete 1", "DELETE-SLOT-1"),
        ("otp swap", "SWAP-SLOTS"),
        ("otp settings 1", "UPDATE-SLOT-1"),
        ("otp ndef 1 --prefix https://a", "SET-NDEF"),
    ] {
        for last in [status([5, 7, 4], 4), vec![0x69, 0x82]] {
            let mut host = Fake::new(&[word], &[OK, &status([5, 7, 4], 4), &last]);
            let error = go(words, &mut host).unwrap_err();
            assert!(error.contains("not confirmed"), "{error}");
            assert_eq!(host.sent().len(), 3);
        }
    }
}
