//! `openpgp set-retries` over the fakes (`yubico:openpgp-pin-retries`). The `PIN` is invented.

use super::{Fake, NO_KDF, OK, PGP_KDF, PGP_SELECT, PGP_STATUS, go, status, with_data};

const PIN: &str = "11112222";
const VERSION: &[u8] = &[0, 0xf1, 0, 0];
/// The page's example version, 1.0.7.
const ANSWER: &[u8] = &[1, 0, 7, 0x90, 0x00];
const LINE: &str = "openpgp set-retries 4 5 6 --reader R";

fn verify() -> Vec<u8> {
    with_data(&[0, 0x20, 0, 0x83], &[PIN.as_bytes()])
}

#[test]
fn it_verifies_the_admin_pin_and_sends_the_three_counts() {
    for version in [ANSWER, &[5, 4, 3, 0x90, 0x00]] {
        let mut fake = Fake::new(
            &["SET-OPENPGP-RETRIES", PIN],
            &[OK, version, &status(3, 3), NO_KDF, OK, OK],
        );
        let text = go(LINE, &mut fake).unwrap();
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT.to_vec(),
                VERSION.to_vec(),
                PGP_STATUS.to_vec(),
                PGP_KDF.to_vec(),
                verify(),
                // The page's example has `05 05 05` here.
                vec![0, 0xf2, 0, 0, 3, 4, 5, 6],
            ]
        );
        assert!(fake.asked_before_opening());
        let said = fake.said.join("\n");
        assert!(said.contains("RETURN TO THE DEFAULTS"), "{said}");
        assert!(said.contains("inferred"), "{said}");
        assert!(!format!("{text}\n{said}").contains(PIN));
    }
}

#[test]
fn a_refused_line_opens_nothing() {
    for (line, typed) in [
        (LINE, &["yes", PIN][..]),
        (LINE, &["SET-OPENPGP-RETRIES", "1234"]),
        (
            "openpgp set-retries 0 5 6 --reader R",
            &["SET-OPENPGP-RETRIES", PIN],
        ),
        (
            "openpgp set-retries 4 0 6 --reader R",
            &["SET-OPENPGP-RETRIES", PIN],
        ),
        (
            "openpgp set-retries 4 5 0 --reader R",
            &["SET-OPENPGP-RETRIES", PIN],
        ),
        (
            "openpgp set-retries 4 5 100 --reader R",
            &["SET-OPENPGP-RETRIES", PIN],
        ),
        (
            "openpgp set-retries 4 5 --reader R",
            &["SET-OPENPGP-RETRIES", PIN],
        ),
    ] {
        let mut fake = Fake::new(typed, &[]);
        go(line, &mut fake).unwrap_err();
        assert!(!fake.opened(), "{line} {typed:?}");
    }
}

#[test]
fn another_card_a_kdf_card_and_a_blocked_pin_get_no_pin() {
    // A `KDF` object with the algorithm, hash, count and three salts.
    let mut kdf = vec![0x81, 1, 3, 0x82, 1, 8, 0x83, 4, 0, 1, 0, 0];
    for tag in [0x84, 0x86] {
        kdf.extend([tag, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    }
    kdf.extend([0x90, 0x00]);
    let status_ok = status(3, 3);
    let blocked = status(3, 0);
    for (answers, count) in [
        (&[OK, &[0x6d, 0x00]][..], 2),
        (&[OK, &[1, 0, 6, 0x90, 0x00]], 2),
        (&[OK, &[1, 0, 0x90, 0x00]], 2),
        (&[OK, ANSWER, &status_ok, &kdf], 4),
        (&[OK, ANSWER, &blocked, NO_KDF], 4),
    ] {
        let mut fake = Fake::new(&["SET-OPENPGP-RETRIES", PIN], answers);
        let error = go(LINE, &mut fake).unwrap_err();
        assert!(error.contains("no PIN was sent"), "{error}");
        assert_eq!(fake.sent().len(), count, "{error}");
    }
}

#[test]
fn a_wrong_admin_pin_stops_before_the_write() {
    let mut fake = Fake::new(
        &["SET-OPENPGP-RETRIES", PIN],
        &[
            OK,
            ANSWER,
            &status(3, 3),
            NO_KDF,
            &[0x69, 0x82],
            &status(3, 2),
        ],
    );
    let error = go(LINE, &mut fake).unwrap_err();
    assert!(error.contains("Tries left: 2"), "{error}");
    assert!(!fake.sent().iter().any(|sent| sent.starts_with(&[0, 0xf2])));
}
