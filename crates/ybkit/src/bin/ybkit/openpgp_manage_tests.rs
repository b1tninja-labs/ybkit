//! The `openpgp::manage` command lines over the fakes: the exact bytes, and that a refusal sends
//! nothing it should not. Every `PIN`, code and certificate is invented.

use crate::openpgp::manage::pem;

use super::{Fake, NO_KDF, OK, PGP_KDF, PGP_SELECT, PGP_STATUS, go, status, with_data};

const ADMIN: &str = "11112222";
const APPLICATION: &[u8] = &[0, 0xca, 0, 0x6e, 0];
const SELECT_SIG: &[u8] = &[0, 0xa5, 2, 4, 6, 0x60, 4, 0x5c, 2, 0x7f, 0x21, 0];
const SELECT_DEC: &[u8] = &[0, 0xa5, 1, 4, 6, 0x60, 4, 0x5c, 2, 0x7f, 0x21, 0];
const SELECT_AUT: &[u8] = &[0, 0xa5, 0, 4, 6, 0x60, 4, 0x5c, 2, 0x7f, 0x21, 0];
const GET_CERTIFICATE: &[u8] = &[0, 0xca, 0x7f, 0x21, 0];
/// What a card holding a small `DER` `SEQUENCE` is exported as.
const DER_PEM: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQU=\n-----END CERTIFICATE-----";
/// A `KDF` object of an algorithm that is not the card specification's.
const BAD_KDF: &[u8] = &[0x81, 1, 2, 0x90, 0x00];

// What is sent with the salts and count of the `KDF` example of `gnupg:openpgp-card` §4.3.2, for
// the user `PIN` `123456`, the reset code `87654321` and the admin `PIN` `12345678`. The user and
// admin values with `SHA-256` are the example's own; all six were computed with Python's
// `hashlib`, which gives those two.
const USER_256: &[u8] = &[
    0x77, 0x37, 0x84, 0xa6, 0x02, 0xb6, 0xc8, 0x1e, 0x3f, 0x09, 0x2f, 0x4d, 0x7d, 0x00, 0xe1, 0x7c,
    0xc8, 0x22, 0xd8, 0x8f, 0x73, 0x60, 0xfc, 0xf2, 0xd2, 0xef, 0x2d, 0x9d, 0x90, 0x1f, 0x44, 0xb6,
];
const CODE_256: &[u8] = &[
    0x66, 0xe9, 0x50, 0xaa, 0x2e, 0xbd, 0x84, 0xa6, 0x44, 0x6d, 0xbd, 0x1c, 0x5e, 0xc0, 0x29, 0x06,
    0x13, 0x6b, 0x43, 0x59, 0xa7, 0x18, 0x2d, 0x05, 0x2a, 0x33, 0xb8, 0x01, 0x8c, 0x45, 0x77, 0x1a,
];
const ADMIN_256: &[u8] = &[
    0x26, 0x75, 0xd6, 0x16, 0x4a, 0x0d, 0x48, 0x27, 0xd1, 0xd0, 0x0c, 0x7e, 0xea, 0x62, 0x0d, 0x01,
    0x5c, 0x00, 0x03, 0x0a, 0x1c, 0xab, 0x38, 0xb4, 0xd0, 0xdd, 0x60, 0x0b, 0x27, 0xdc, 0x96, 0x30,
];
const USER_512: &[u8] = &[
    0x9c, 0xb1, 0x02, 0xd4, 0x45, 0x2e, 0x43, 0x1f, 0x93, 0x38, 0xc8, 0x37, 0xac, 0x67, 0xd7, 0x13,
    0x79, 0x4d, 0x3c, 0xa9, 0x3b, 0x03, 0xd5, 0x3f, 0x9e, 0x08, 0x21, 0x6a, 0x83, 0xb6, 0x1e, 0xc6,
    0xc0, 0xfc, 0xae, 0x8f, 0x41, 0x6c, 0xb8, 0xad, 0x7d, 0x18, 0x0a, 0x46, 0xda, 0xb0, 0xc4, 0x8e,
    0x7e, 0x6a, 0x5f, 0x2a, 0x53, 0x3d, 0x62, 0x55, 0x5f, 0xd6, 0x6f, 0x99, 0xf0, 0xdc, 0xe3, 0x4f,
];
const CODE_512: &[u8] = &[
    0x64, 0xa9, 0xda, 0x31, 0x5a, 0x80, 0x3c, 0x3c, 0x68, 0xb5, 0x5c, 0xd2, 0xa9, 0x28, 0xfa, 0x00,
    0x37, 0xa9, 0xa6, 0x79, 0x56, 0xa4, 0xd0, 0xc8, 0x46, 0x93, 0x25, 0x11, 0x75, 0x5c, 0x68, 0xbd,
    0xee, 0x8c, 0xb9, 0x6f, 0x6e, 0xca, 0x8e, 0xb7, 0x2d, 0x9c, 0xe3, 0x2c, 0xcf, 0x9f, 0x1d, 0xf8,
    0xbb, 0x0d, 0xf1, 0xf9, 0x71, 0xd4, 0x28, 0x48, 0x51, 0x73, 0x33, 0xc7, 0xb3, 0xe0, 0xe5, 0x3f,
];
const ADMIN_512: &[u8] = &[
    0xfc, 0x89, 0x5c, 0xf2, 0x0d, 0x5e, 0x83, 0x75, 0xf7, 0x8f, 0x64, 0xe5, 0x89, 0xf7, 0xda, 0xbb,
    0x87, 0x7d, 0x3a, 0xca, 0x9c, 0x91, 0xbb, 0x20, 0xfd, 0x07, 0x32, 0x30, 0x6d, 0xc9, 0x0d, 0x2f,
    0xfa, 0x6b, 0xbf, 0x34, 0xd8, 0x10, 0xa9, 0xa9, 0x72, 0x19, 0x77, 0x8d, 0x93, 0x45, 0x8f, 0xa1,
    0xb7, 0xfb, 0x24, 0x38, 0xb1, 0x11, 0x05, 0xae, 0x60, 0xb9, 0x76, 0x80, 0x49, 0xdc, 0xbc, 0xde,
];

/// The example's `KDF` object (`§4.3.2`), with the hash and the salts chosen.
fn kdf(hash: u8, reset_salt: bool) -> Vec<u8> {
    let mut object = vec![0x81, 1, 3, 0x82, 1, hash, 0x83, 4];
    object.extend(100_000_u32.to_be_bytes());
    let salts: &[(u8, u8)] = &[(0x84, 0x30), (0x85, 0x10), (0x86, 0x41)];
    for &(tag, first) in salts {
        if tag == 0x85 && !reset_salt {
            continue;
        }
        object.extend([tag, 8]);
        object.extend(first..first + 8);
    }
    object.extend([0x90, 0x00]);
    object
}

fn verify() -> Vec<u8> {
    with_data(&[0, 0x20, 0, 0x83], &[ADMIN.as_bytes()])
}

fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = tag.to_vec();
    if value.len() > 127 {
        bytes.push(0x81);
    }
    bytes.push(u8::try_from(value.len()).unwrap());
    bytes.extend(value);
    bytes
}

/// What a `6E` answer says in these tests.
struct Card {
    /// The first byte of the extended capabilities.
    flags: u8,
    max_certificate: u16,
    /// The third byte of the card capabilities: `80` chaining, `40` extended lengths.
    transfer: u8,
    /// Key information of the three keys.
    keys: [u8; 3],
    /// The signature key's touch policy.
    touch: u8,
}

const CARD: Card = Card {
    flags: 0x34,
    max_certificate: 2048,
    transfer: 0,
    keys: [1, 1, 1],
    touch: 0,
};

impl Card {
    fn answer(&self) -> Vec<u8> {
        let [high, low] = self.max_certificate.to_be_bytes();
        let historical = [0, 0x73, 0, 0, self.transfer, 5, 0x90, 0];
        let discretionary = [
            tlv(&[0xc0], &[self.flags, 0, 0, 0, high, low, 0, 255, 0, 0]),
            tlv(
                &[0xde],
                &[1, self.keys[0], 2, self.keys[1], 3, self.keys[2]],
            ),
            tlv(&[0xd6], &[self.touch, 0x20]),
        ]
        .concat();
        let body = [
            tlv(&[0x5f, 0x52], &historical),
            tlv(&[0x7f, 0x66], &[2, 2, 0x08, 0, 2, 2, 0x08, 0]),
            tlv(&[0x73], &discretionary),
        ]
        .concat();
        let mut answer = tlv(&[0x6e], &body);
        answer.extend([0x90, 0x00]);
        answer
    }
}

/// Run a command line whose words may hold anything, unlike `go`.
fn run(words: &[&str], fake: &mut Fake) -> Result<String, String> {
    super::super::run(words, fake)
}

#[test]
fn change_reset_code_verifies_and_writes_d3() {
    let code = "reset-code-1";
    let mut fake = Fake::new(
        &["SET-RESET-CODE", ADMIN, code, code],
        &[OK, &status(3, 3), NO_KDF, OK, OK],
    );
    go("openpgp change-reset-code --reader R", &mut fake).unwrap();
    let set = with_data(&[0, 0xda, 0, 0xd3], &[code.as_bytes()]);
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &verify(), &set]
    );
    assert!(fake.asked_before_opening());
}

#[test]
fn unblock_with_the_reset_code_sends_it_once_and_shows_what_is_left() {
    let code = "reset-code-1";
    // `status` has no reset code tries; the byte before the admin's is that count.
    let with_tries = |tries| vec![0, 127, 127, 127, 0, tries, 3, 0x90, 0x00];
    let request = with_data(&[0, 0x2c, 0, 0x81], &[code.as_bytes(), b"333444"]);

    let mut fake = Fake::new(
        &[code, "333444", "333444"],
        &[OK, &with_tries(3), NO_KDF, OK],
    );
    go("openpgp unblock-pin --reset-code --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF, &request]);

    let mut fake = Fake::new(
        &[code, "333444", "333444"],
        &[OK, &with_tries(3), NO_KDF, &[0x69, 0x82], &with_tries(2)],
    );
    let error = go("openpgp unblock-pin --reset-code --reader R", &mut fake).unwrap_err();
    assert!(error.contains("Reset code tries left: 2"), "{error}");
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &request, PGP_STATUS]
    );

    let mut fake = Fake::new(
        &[code, "333444", "333444"],
        &[OK, &with_tries(0), NO_KDF, OK],
    );
    let error = go("openpgp unblock-pin --reset-code --reader R", &mut fake).unwrap_err();
    assert!(error.contains("tries left: 0"), "{error}");
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF]);
}

#[test]
fn signature_policy_writes_the_first_status_byte_when_the_card_allows_it() {
    for (word, byte) in [("once", 1), ("always", 0)] {
        let mut fake = Fake::new(
            &["SET-SIGNATURE-POLICY", ADMIN],
            &[OK, &CARD.answer(), &status(3, 3), NO_KDF, OK, OK],
        );
        go(
            &format!("openpgp set-signature-policy {word} --reader R"),
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT,
                APPLICATION,
                PGP_STATUS,
                PGP_KDF,
                &verify(),
                &[0, 0xda, 0, 0xc4, 1, byte]
            ]
        );
    }
    let fixed = Card {
        flags: 0x24,
        ..CARD
    };
    let mut fake = Fake::new(&["SET-SIGNATURE-POLICY", ADMIN], &[OK, &fixed.answer()]);
    go("openpgp set-signature-policy once --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
}

#[test]
fn set_touch_writes_the_flag_with_the_button_byte() {
    for (word, confirmation, code) in [
        ("off", "SET-TOUCH", 0),
        ("on", "SET-TOUCH", 1),
        ("cached", "SET-TOUCH", 3),
        ("fixed", "PERMANENT-TOUCH", 2),
        ("cached-fixed", "PERMANENT-TOUCH", 4),
    ] {
        let mut fake = Fake::new(
            &[confirmation, ADMIN],
            &[OK, &CARD.answer(), &status(3, 3), NO_KDF, OK, OK],
        );
        go(
            &format!("openpgp keys set-touch sig {word} --reader R"),
            &mut fake,
        )
        .unwrap();
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT,
                APPLICATION,
                PGP_STATUS,
                PGP_KDF,
                &verify(),
                &[0, 0xda, 0, 0xd6, 2, code, 0x20]
            ]
        );
    }
    let mut fake = Fake::new(
        &["SET-TOUCH", ADMIN],
        &[OK, &[0, 0x20, 0x90, 0], &status(3, 3), NO_KDF, OK, OK],
    );
    go("openpgp keys set-touch att on --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [
            PGP_SELECT,
            &[0, 0xca, 0, 0xd9, 0],
            PGP_STATUS,
            PGP_KDF,
            &verify(),
            &[0, 0xda, 0, 0xd9, 2, 1, 0x20]
        ]
    );
}

#[test]
fn a_permanent_touch_setting_is_left_alone_and_needs_its_own_word() {
    for policy in [2, 4] {
        let card = Card {
            touch: policy,
            ..CARD
        };
        let mut fake = Fake::new(&["SET-TOUCH", ADMIN], &[OK, &card.answer()]);
        let error = go("openpgp keys set-touch sig off --reader R", &mut fake).unwrap_err();
        assert!(error.contains("permanent"), "{error}");
        assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);

        let mut fake = Fake::new(&["SET-TOUCH", ADMIN], &[OK, &[policy, 0x20, 0x90, 0]]);
        go("openpgp keys set-touch att off --reader R", &mut fake).unwrap_err();
        assert_eq!(fake.sent().len(), 2);
    }
    // No flag reported for the key: nothing is verified.
    let mut fake = Fake::new(&["SET-TOUCH", ADMIN], &[OK, &CARD.answer()]);
    go("openpgp keys set-touch dec on --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    // The ordinary word does not fix a setting.
    let mut fake = Fake::new(&["SET-TOUCH", ADMIN], &[]);
    go("openpgp keys set-touch sig fixed --reader R", &mut fake).unwrap_err();
    assert!(!fake.opened());
}

#[test]
fn attestation_key_info_reads_five_objects_and_no_pin() {
    let mut fake = Fake::new(
        &[],
        &[
            OK,
            &[1, 8, 0, 0, 17, 0, 0x90, 0],
            &[0xab, 0x90, 0],
            &[0x6a, 0x88],
            &[0x3b, 0x9a, 0xca, 0, 0x90, 0],
            &[1, 0x20, 0x90, 0],
        ],
    );
    let text = go("openpgp keys info att --reader R", &mut fake).unwrap();
    let get = |tag| vec![0, 0xca, 0, tag, 0];
    assert_eq!(
        fake.sent(),
        [
            PGP_SELECT.to_vec(),
            get(0xda),
            get(0xdb),
            get(0xdc),
            get(0xdd),
            get(0xd9)
        ]
    );
    for line in [
        "CA fingerprint: not read (the card answered 6A88)",
        "generated: 2001-09-09 01:46:40 UTC",
        "touch: on",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

#[test]
fn attest_writes_the_statement_and_reads_it_back() {
    for (word, p1, select) in [
        ("sig", 1, SELECT_SIG),
        ("dec", 2, SELECT_DEC),
        ("aut", 3, SELECT_AUT),
    ] {
        let mut fake = Fake::new(
            &["OVERWRITE-CERTIFICATE"],
            &[
                OK,
                &CARD.answer(),
                OK,
                OK,
                &[0x30, 3, 2, 0x61, 2],
                &[1, 5, 0x90, 0],
            ],
        );
        let text = go(&format!("openpgp keys attest {word} --reader R"), &mut fake).unwrap();
        assert_eq!(text, DER_PEM);
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT,
                APPLICATION,
                &[0x80, 0xfb, p1, 0, 0],
                select,
                GET_CERTIFICATE,
                &[0, 0xc0, 0, 0, 2]
            ]
        );
    }
}

#[test]
fn attest_verifies_only_the_password_asked_for_and_refuses_an_imported_key() {
    for (who, reference, pin) in [
        ("user-signing", 0x81, "333444"),
        ("user", 0x82, "333444"),
        ("admin", 0x83, ADMIN),
    ] {
        let mut fake = Fake::new(
            &["OVERWRITE-CERTIFICATE", pin],
            &[OK, &CARD.answer(), &status(3, 3), NO_KDF, OK, &[0x69, 0x85]],
        );
        let words = format!("openpgp keys attest sig --verify {who} --reader R");
        go(&words, &mut fake).unwrap_err();
        let check = with_data(&[0, 0x20, 0, reference], &[pin.as_bytes()]);
        assert_eq!(
            fake.sent()[1..],
            [
                APPLICATION.to_vec(),
                PGP_STATUS.to_vec(),
                PGP_KDF.to_vec(),
                check,
                vec![0x80, 0xfb, 1, 0, 0]
            ]
        );
    }
    for keys in [[2, 1, 1], [0, 1, 1]] {
        let card = Card { keys, ..CARD };
        let mut fake = Fake::new(&["OVERWRITE-CERTIFICATE"], &[OK, &card.answer(), OK]);
        go("openpgp keys attest sig --reader R", &mut fake).unwrap_err();
        assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    }
    let mut fake = Fake::new(
        &["OVERWRITE-CERTIFICATE"],
        &[OK, &CARD.answer(), &[0x69, 0x82], OK],
    );
    let error = go("openpgp keys attest sig --reader R", &mut fake).unwrap_err();
    assert!(error.contains("--verify"), "{error}");
    assert_eq!(fake.sent().len(), 3);
}

#[test]
fn export_selects_the_slot_and_sends_no_pin() {
    let mut fake = Fake::new(&[], &[OK, OK, &[0x30, 3, 2, 1, 5, 0x90, 0]]);
    let text = go("openpgp certificates export sig --reader R", &mut fake).unwrap();
    assert_eq!(text, DER_PEM);
    assert_eq!(fake.sent(), [PGP_SELECT, SELECT_SIG, GET_CERTIFICATE]);

    let mut fake = Fake::new(&[], &[OK, &[0x30, 3, 2, 1, 5, 0x90, 0]]);
    let text = go("openpgp certificates export att --reader R", &mut fake).unwrap();
    assert_eq!(text, DER_PEM);
    assert_eq!(fake.sent(), [PGP_SELECT, &[0, 0xca, 0, 0xfc, 0]]);

    for (answer, word) in [
        (&[0x90, 0][..], "no authentication certificate"),
        (&[0x6a, 0x88], "no authentication certificate"),
        (&[1, 2, 0x90, 0], "not one DER certificate"),
    ] {
        let mut fake = Fake::new(&[], &[OK, OK, answer]);
        let error = go("openpgp certificates export aut --reader R", &mut fake).unwrap_err();
        assert!(error.contains(word), "{error}");
    }
    // The slot not selected: nothing is read, or it would be another key's.
    let mut fake = Fake::new(&[], &[OK, &[0x6b, 0], OK]);
    go("openpgp certificates export sig --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, SELECT_SIG]);
}

/// A certificate as long as a `DER` `SEQUENCE` of `length` content bytes, above 255.
fn long(length: u16) -> Vec<u8> {
    let total = usize::from(length) + 4;
    (0..total)
        .map(pem::sample)
        .find(|der| der.len() == total)
        .expect("a certificate of that length")
}

fn import(slot: &str, word: &str, card: &Card, file: Vec<u8>, extra: usize) -> (Fake, bool) {
    let mut answers = vec![
        OK.to_vec(),
        card.answer(),
        status(3, 3),
        NO_KDF.to_vec(),
        OK.to_vec(),
    ];
    answers.extend(std::iter::repeat_n(OK.to_vec(), extra));
    let answers: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
    let mut fake = Fake::new(&[word, ADMIN], &answers);
    fake.file = file;
    let words = [
        "openpgp",
        "certificates",
        "import",
        slot,
        "a file.pem",
        "--reader",
        "R",
    ];
    let done = run(&words, &mut fake).is_ok();
    (fake, done)
}

fn before_the_write() -> Vec<Vec<u8>> {
    vec![
        PGP_SELECT.to_vec(),
        APPLICATION.to_vec(),
        PGP_STATUS.to_vec(),
        PGP_KDF.to_vec(),
        verify(),
    ]
}

#[test]
fn import_selects_the_slot_and_writes_the_der_of_the_file() {
    let der = pem::sample(0);
    for file in [der.clone(), pem::encode(&der).into_bytes()] {
        let (fake, done) = import("dec", "OVERWRITE-CERTIFICATE", &CARD, file, 2);
        assert!(done);
        let mut expected = before_the_write();
        expected.push(SELECT_DEC.to_vec());
        expected.push(with_data(&[0, 0xda, 0x7f, 0x21], &[&der]));
        assert_eq!(fake.sent(), expected);
    }
}

#[test]
fn a_long_certificate_goes_extended_or_chained_as_the_card_announces() {
    let der = long(300);
    let extended = Card {
        transfer: 0x40,
        ..CARD
    };
    let (fake, done) = import("sig", "OVERWRITE-CERTIFICATE", &extended, der.clone(), 2);
    assert!(done);
    let mut command = vec![0, 0xda, 0x7f, 0x21, 0, 1, 48];
    command.extend(&der);
    assert_eq!(fake.sent().last().unwrap(), &command);

    let chained = Card {
        transfer: 0x80,
        ..CARD
    };
    let (fake, done) = import(
        "att",
        "REPLACE-ATTESTATION-CERTIFICATE",
        &chained,
        der.clone(),
        2,
    );
    assert!(done);
    let mut expected = before_the_write();
    expected.push([&[0x10, 0xda, 0, 0xfc, 255][..], &der[..255]].concat());
    expected.push(with_data(&[0, 0xda, 0, 0xfc], &[&der[255..]]));
    assert_eq!(fake.sent(), expected);

    // A refused first part stops the chain.
    let (fake, done) = import("sig", "OVERWRITE-CERTIFICATE", &chained, der.clone(), 1);
    assert!(!done);
    assert_eq!(fake.sent().len(), before_the_write().len() + 2);
}

#[test]
fn a_key_a_request_or_a_pfx_is_not_stored_as_a_certificate() {
    for file in pem::not_certificates() {
        for (slot, word) in [
            ("sig", "OVERWRITE-CERTIFICATE"),
            ("att", "REPLACE-ATTESTATION-CERTIFICATE"),
        ] {
            let (fake, done) = import(slot, word, &CARD, file.clone(), 2);
            assert!(!done);
            assert!(!fake.opened());
        }
    }
}

#[test]
fn a_certificate_the_card_will_not_take_sends_no_pin() {
    let small = Card {
        max_certificate: 4,
        ..CARD
    };
    for (card, file) in [(&small, pem::sample(0)), (&CARD, long(300))] {
        let (fake, done) = import("sig", "OVERWRITE-CERTIFICATE", card, file, 2);
        assert!(!done);
        assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    }
    // These stop before anything is opened.
    for file in [long(2045), b"not a certificate".to_vec(), Vec::new()] {
        let (fake, done) = import("att", "REPLACE-ATTESTATION-CERTIFICATE", &CARD, file, 2);
        assert!(!done);
        assert!(!fake.opened());
    }
    // The word for a key's certificate does not replace the factory attestation certificate.
    let (fake, done) = import("att", "OVERWRITE-CERTIFICATE", &CARD, pem::sample(0), 2);
    assert!(!done);
    assert!(!fake.opened());
}

#[test]
fn delete_writes_no_data_to_the_selected_slot_only() {
    let answers: &[&[u8]] = &[OK, &status(3, 3), NO_KDF, OK, OK, OK];
    let mut fake = Fake::new(&["DELETE-CERTIFICATE", ADMIN], answers);
    go("openpgp certificates delete aut --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [
            PGP_SELECT,
            PGP_STATUS,
            PGP_KDF,
            &verify(),
            SELECT_AUT,
            &[0, 0xda, 0x7f, 0x21]
        ]
    );
    let mut fake = Fake::new(
        &["DELETE-CERTIFICATE", ADMIN],
        &[OK, &status(3, 3), NO_KDF, OK, &[0x6b, 0], OK],
    );
    go("openpgp certificates delete sig --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent().last().unwrap(), SELECT_SIG);
}

/// Every command line that writes or verifies, with what is typed for it.
const WRITES: &[(&str, &[&str])] = &[
    (
        "change-reset-code",
        &["SET-RESET-CODE", ADMIN, "sesame-code", "sesame-code"],
    ),
    (
        "unblock-pin --reset-code",
        &["sesame-code", "sesame-pin", "sesame-pin"],
    ),
    (
        "set-signature-policy once",
        &["SET-SIGNATURE-POLICY", ADMIN],
    ),
    ("keys set-touch sig on", &["SET-TOUCH", ADMIN]),
    ("keys set-touch att on", &["SET-TOUCH", ADMIN]),
    (
        "keys attest sig --verify user",
        &["OVERWRITE-CERTIFICATE", "sesame-pin"],
    ),
    ("certificates delete sig", &["DELETE-CERTIFICATE", ADMIN]),
];

/// The answers to `SELECT` and to what a command reads before the password status.
fn opening(command: &str) -> Vec<Vec<u8>> {
    let mut answers = vec![OK.to_vec()];
    if command.starts_with("set-signature")
        || command.contains("set-touch sig")
        || command.contains("attest")
        || command.contains("import")
    {
        answers.push(CARD.answer());
    }
    if command.contains("set-touch att") {
        answers.push(vec![0, 0x20, 0x90, 0]);
    }
    answers
}

/// The status of a card that takes values up to 127 bytes, with three tries of each.
fn roomy() -> Vec<u8> {
    vec![0, 127, 127, 127, 3, 3, 3, 0x90, 0x00]
}

#[test]
fn a_kdf_card_is_sent_the_reset_code_derived_with_its_own_salt() {
    for (hash, user, code, admin) in [
        (8, USER_256, CODE_256, ADMIN_256),
        (10, USER_512, CODE_512, ADMIN_512),
    ] {
        let mut fake = Fake::new(
            &["SET-RESET-CODE", "12345678", "87654321", "87654321"],
            &[OK, &roomy(), &kdf(hash, true), OK, OK],
        );
        go("openpgp change-reset-code --reader R", &mut fake).unwrap();
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT,
                PGP_STATUS,
                PGP_KDF,
                &with_data(&[0, 0x20, 0, 0x83], &[admin]),
                &with_data(&[0, 0xda, 0, 0xd3], &[code]),
            ]
        );

        let mut fake = Fake::new(
            &["87654321", "123456", "123456"],
            &[OK, &roomy(), &kdf(hash, true), OK],
        );
        go("openpgp unblock-pin --reset-code --reader R", &mut fake).unwrap();
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT,
                PGP_STATUS,
                PGP_KDF,
                &with_data(&[0, 0x2c, 0, 0x81], &[code, user]),
            ]
        );
    }
}

#[test]
fn a_kdf_card_is_sent_derived_values_by_the_other_commands() {
    let card = CARD.answer();
    let check = |reference, value: &[u8]| with_data(&[0, 0x20, 0, reference], &[value]);
    for (command, word) in [
        ("set-signature-policy once", "SET-SIGNATURE-POLICY"),
        ("keys set-touch sig on", "SET-TOUCH"),
        ("keys set-touch att on", "SET-TOUCH"),
        ("certificates delete sig", "DELETE-CERTIFICATE"),
        ("certificates import sig f", "OVERWRITE-CERTIFICATE"),
    ] {
        let mut answers = opening(command);
        answers.extend([roomy(), kdf(8, false)]);
        answers.extend([OK.to_vec(), OK.to_vec(), OK.to_vec()]);
        let answers: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
        let mut fake = Fake::new(&[word, "12345678"], &answers);
        fake.file = pem::sample(0);
        go(&format!("openpgp {command} --reader R"), &mut fake).unwrap();
        assert!(fake.sent().contains(&check(0x83, ADMIN_256)), "{command}");
    }
    for (who, typed, reference, value) in [
        ("user-signing", "123456", 0x81, USER_256),
        ("user", "123456", 0x82, USER_256),
        ("admin", "12345678", 0x83, ADMIN_256),
    ] {
        let mut fake = Fake::new(
            &["OVERWRITE-CERTIFICATE", typed],
            &[OK, &card, &roomy(), &kdf(8, false), OK, &[0x69, 0x85]],
        );
        let words = format!("openpgp keys attest sig --verify {who} --reader R");
        go(&words, &mut fake).unwrap_err();
        assert_eq!(fake.sent()[4], check(reference, value), "{who}");
    }
}

#[test]
fn a_reset_code_that_cannot_be_derived_or_held_sends_nothing() {
    // No salt for the code, and a card that takes 32 bytes where the hash gives 64.
    let short = vec![0, 127, 32, 127, 3, 3, 3, 0x90, 0x00];
    for (status, object, words) in [
        (roomy(), kdf(8, false), "no salt for the reset code"),
        (short, kdf(10, true), "at most 32"),
    ] {
        for (command, typed) in [
            (
                "change-reset-code",
                &["SET-RESET-CODE", "12345678", "87654321", "87654321"][..],
            ),
            (
                "unblock-pin --reset-code",
                &["87654321", "123456", "123456"],
            ),
        ] {
            let mut fake = Fake::new(typed, &[OK, &status, &object, OK, OK]);
            let error = go(&format!("openpgp {command} --reader R"), &mut fake).unwrap_err();
            assert!(error.contains(words), "{command}: {error}");
            assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF], "{command}");
        }
    }
}

#[test]
fn a_kdf_that_cannot_be_followed_is_sent_no_pin() {
    for (command, typed) in WRITES {
        let mut answers = opening(command);
        answers.extend([roomy(), BAD_KDF.to_vec(), OK.to_vec(), OK.to_vec()]);
        let answers: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
        let mut fake = Fake::new(typed, &answers);
        let error = go(&format!("openpgp {command} --reader R"), &mut fake).unwrap_err();
        assert!(error.contains("KDF"), "{command}: {error}");
        assert_eq!(fake.sent().last().unwrap(), PGP_KDF, "{command}");
    }
}

#[test]
fn without_the_word_nothing_is_opened() {
    for (command, typed) in WRITES {
        if command.starts_with("unblock") {
            continue;
        }
        let mut typed = typed.to_vec();
        typed[0] = "yes";
        let mut fake = Fake::new(&typed, &[]);
        go(&format!("openpgp {command} --reader R"), &mut fake).unwrap_err();
        assert!(!fake.opened(), "{command}");
    }
}

#[test]
fn what_cannot_be_right_opens_nothing_and_no_secret_is_repeated() {
    for (command, typed) in [
        (
            "change-reset-code",
            &["SET-RESET-CODE", ADMIN, "sesame", "sesame"][..],
        ),
        (
            "change-reset-code",
            &["SET-RESET-CODE", ADMIN, "sesame-one", "sesame-two"],
        ),
        (
            "unblock-pin --reset-code",
            &["sesame", "sesame-pin", "sesame-pin"],
        ),
        (
            "unblock-pin --reset-code",
            &["sesame-code", "sesam", "sesam"],
        ),
        ("set-signature-policy once", &["sesame-pin"]),
    ] {
        let mut fake = Fake::new(typed, &[]);
        let error = go(&format!("openpgp {command} --reader R"), &mut fake).unwrap_err();
        assert!(!fake.opened(), "{command} {typed:?}");
        let everything = format!("{error}\n{}", fake.said.join("\n"));
        assert!(!everything.contains("sesame"), "{everything}");
    }
    for (command, typed) in WRITES {
        // The card refuses the first command that carries a secret.
        let status = vec![0, 127, 127, 127, 3, 3, 3, 0x90, 0x00];
        let mut answers = opening(command);
        answers.extend([status.clone(), NO_KDF.to_vec()]);
        answers.extend([vec![0x69, 0x82], status]);
        let count = answers.len();
        let answers: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
        let mut fake = Fake::new(typed, &answers);
        let error = go(&format!("openpgp {command} --reader R"), &mut fake).unwrap_err();
        let everything = format!("{error}\n{}", fake.said.join("\n"));
        assert!(!everything.contains("sesame"), "{everything}");
        assert!(!everything.contains(ADMIN), "{everything}");
        assert!(fake.sent().len() >= count - 1, "{command}: {error}");
    }
}

#[test]
fn a_wrong_admin_pin_writes_nothing_and_shows_the_tries() {
    let mut fake = Fake::new(
        &["DELETE-CERTIFICATE", ADMIN],
        &[OK, &status(3, 3), NO_KDF, &[0x69, 0x82], &status(3, 2), OK],
    );
    let error = go("openpgp certificates delete sig --reader R", &mut fake).unwrap_err();
    assert!(error.contains("Tries left: 2"), "{error}");
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &verify(), PGP_STATUS]
    );
}

#[test]
fn a_word_that_is_not_a_command_is_refused() {
    for words in [
        "openpgp certificates delete att",
        "openpgp certificates import sig",
        "openpgp keys attest att",
        "openpgp keys attest sig --verify root",
        "openpgp keys set-touch sig maybe",
        "openpgp set-signature-policy sometimes",
        "openpgp set-retries 3 3 3",
    ] {
        let mut fake = Fake::new(&[], &[]);
        let error = go(&format!("{words} --reader R"), &mut fake).unwrap_err();
        assert!(error.starts_with("usage:"), "{words}: {error}");
        assert!(!fake.opened());
    }
}
