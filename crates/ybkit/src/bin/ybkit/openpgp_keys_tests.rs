//! `openpgp keys generate`, `keys info` and `keys export-public` over the fakes: the exact bytes,
//! and that a refusal sends nothing it should not. Every `PIN` is invented.
//!
//! `openpgp_card_exports.txt` is `gpgkit`'s `tests/data/card_exports.txt`: keys and signatures made
//! with `OpenSSL` standing in for a card, and public key blocks `GnuPG` imported. The fingerprints of
//! the generated keys, of the `cv25519` subkey and of the `P-384` `ECDH` key were computed apart from
//! `gpgkit`, with Python's `hashlib`, after `RFC 9580` §5.5.

use gpgkit::armor_public_key;

use super::{Fake, NO_KDF, OK, PGP_KDF, PGP_SELECT, PGP_STATUS, go, status, with_data};

const ADMIN: &str = "11112222";
const PIN: &str = "123456";
const USER_ID: &str = "gpgkit test <test@example.invalid>";
/// The creation time of every key and signature of the fixtures.
const CREATED: u32 = 1_700_000_000;
const FIXTURES: &str = include_str!("openpgp_card_exports.txt");

const APPLICATION: &[u8] = &[0, 0xca, 0, 0x6e, 0];
const ALGORITHMS: &[u8] = &[0, 0xca, 0, 0xfa, 0];
const COUNTER: &[u8] = &[0, 0xca, 0, 0x7a, 0];
const READ_SIG: &[u8] = &[0, 0x47, 0x81, 0, 2, 0xb6, 0, 0];
const READ_DEC: &[u8] = &[0, 0x47, 0x81, 0, 2, 0xb8, 0, 0];
const READ_AUT: &[u8] = &[0, 0x47, 0x81, 0, 2, 0xa4, 0, 0];
const GENERATE_SIG: &[u8] = &[0, 0x47, 0x80, 0, 2, 0xb6, 0, 0];

const RSA2048: &[u8] = &[1, 8, 0, 0, 0x11, 0];
const RSA4096: &[u8] = &[1, 0x10, 0, 0, 0x11, 0];
const ECDSA_P256: &[u8] = &[0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const ECDSA_P384: &[u8] = &[0x13, 0x2b, 0x81, 0x04, 0x00, 0x22];
const ECDH_P384: &[u8] = &[0x12, 0x2b, 0x81, 0x04, 0x00, 0x22];
const ED25519: &[u8] = &[0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01];
const CV25519: &[u8] = &[
    0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
];

/// The public point of the fixtures' `cv25519` subkey.
const CV_POINT: &str = "ce97955db4e5c16e4ce65bb0a385a87cf5457bb9e9927b76b1610364c6ac3c0e";
const CV_PRINT: &str = "9c4a0957962ada5734b4fbf35ab792655e983e18";

/// The `PIN` status of a card whose user `PIN` stays good for more than one signature.
const STAYS_VERIFIED: [u8; 9] = [1, 127, 127, 127, 3, 0, 3, 0x90, 0x00];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// One row of the fixtures.
struct Row {
    public: Vec<u8>,
    inputs: [Vec<u8>; 2],
    signatures: [Vec<u8>; 2],
    block: Vec<u8>,
    print: String,
}

fn row(kind: &str) -> Row {
    let line = FIXTURES
        .lines()
        .find(|line| line.split(' ').next() == Some(kind))
        .unwrap();
    let f: Vec<&str> = line.split(' ').collect();
    Row {
        public: hex(f[1]),
        inputs: [hex(f[2]), hex(f[3])],
        signatures: [hex(f[4]), hex(f[5])],
        block: hex(f[6]),
        print: f[7].to_owned(),
    }
}

fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut bytes = tag.to_vec();
    match value.len() {
        length @ 0..=127 => bytes.push(u8::try_from(length).unwrap()),
        length @ 128..=255 => bytes.extend([0x81, u8::try_from(length).unwrap()]),
        length => {
            bytes.push(0x82);
            bytes.extend(u16::try_from(length).unwrap().to_be_bytes());
        }
    }
    bytes.extend(value);
    bytes
}

fn ok(mut data: Vec<u8>) -> Vec<u8> {
    data.extend([0x90, 0x00]);
    data
}

fn point(point: &[u8]) -> Vec<u8> {
    ok(tlv(&[0x7f, 0x49], &tlv(&[0x86], point)))
}

fn rsa(modulus: &[u8]) -> Vec<u8> {
    let parts = [tlv(&[0x81], modulus), tlv(&[0x82], &[1, 0, 1])].concat();
    ok(tlv(&[0x7f, 0x49], &parts))
}

/// What `6E` says of one slot.
#[derive(Clone)]
struct Slot {
    attributes: Vec<u8>,
    status: u8,
    print: Vec<u8>,
    time: u32,
}

fn empty(attributes: &[u8]) -> Slot {
    Slot {
        attributes: attributes.to_vec(),
        status: 0,
        print: vec![0; 20],
        time: 0,
    }
}

fn holds(attributes: &[u8], print: &str) -> Slot {
    Slot {
        attributes: attributes.to_vec(),
        status: 1,
        print: hex(print),
        time: CREATED,
    }
}

/// A `6E` answer with the signature, decryption and authentication slots.
fn application(flags: u8, once: u8, slots: &[Slot; 3]) -> Vec<u8> {
    let aid = [
        0xd2, 0x76, 0, 1, 0x24, 1, 0x03, 0x04, 0, 6, 0, 0, 0x30, 0x39, 0, 0,
    ];
    let mut parts = vec![tlv(&[0xc0], &[flags, 0, 0, 0, 8, 0, 0, 255, 0, 0])];
    for (tag, slot) in (0xc1..).zip(slots) {
        parts.push(tlv(&[tag], &slot.attributes));
    }
    parts.push(tlv(&[0xc4], &[once, 127, 127, 127, 3, 0, 3]));
    let prints: Vec<u8> = slots.iter().flat_map(|s| s.print.clone()).collect();
    parts.push(tlv(&[0xc5], &prints));
    let times: Vec<u8> = slots.iter().flat_map(|s| s.time.to_be_bytes()).collect();
    parts.push(tlv(&[0xcd], &times));
    parts.push(tlv(
        &[0xde],
        &[1, slots[0].status, 2, slots[1].status, 3, slots[2].status],
    ));
    let body = [tlv(&[0x4f], &aid), tlv(&[0x73], &parts.concat())].concat();
    ok(tlv(&[0x6e], &body))
}

fn run(words: &[&str], fake: &mut Fake) -> Result<String, String> {
    super::super::run(words, fake)
}

fn export(fake: &mut Fake) -> Result<String, String> {
    run(
        &[
            "openpgp",
            "keys",
            "export-public",
            "--user-id",
            USER_ID,
            "--reader",
            "R",
        ],
        fake,
    )
}

fn sign(input: &[u8]) -> Vec<u8> {
    let mut bytes = with_data(&[0, 0x2a, 0x9e, 0x9a], &[input]);
    bytes.push(0);
    bytes
}

fn verify_admin() -> Vec<u8> {
    with_data(&[0, 0x20, 0, 0x83], &[ADMIN.as_bytes()])
}

fn verify_signing() -> Vec<u8> {
    with_data(&[0, 0x20, 0, 0x81], &[PIN.as_bytes()])
}

fn offered() -> Vec<u8> {
    let entries = [
        tlv(&[0xc1], RSA2048),
        tlv(&[0xc1], RSA4096),
        tlv(&[0xc1], ECDSA_P256),
        tlv(&[0xc1], ED25519),
        // For deciphering, which no signature key is asked for.
        tlv(&[0xc1], ECDH_P384),
        tlv(&[0xc2], ECDH_P384),
        tlv(&[0xc2], CV25519),
        tlv(&[0xc3], ED25519),
    ]
    .concat();
    ok(tlv(&[0xfa], &entries))
}

/// The answers and bytes of one successful generation.
fn generates(slot: usize, word: &str, attributes: &[u8], public: &[u8], print: &str) {
    let tag = u8::try_from(slot).unwrap();
    let crt = [0xb6, 0xb8, 0xa4][slot];
    // A slot that already has the attributes needs no `FA` read and no `PUT DATA` of them.
    for changes in [false, true] {
        let before = if changes {
            if attributes == RSA2048 {
                RSA4096
            } else {
                RSA2048
            }
        } else {
            attributes
        };
        let mut slots = [empty(RSA2048), empty(RSA2048), empty(RSA2048)];
        slots[slot] = empty(before);
        let data = application(0x34, 0, &slots);
        let fa = offered();
        let (status, public) = (status(3, 3), public.to_vec());
        let mut answers: Vec<&[u8]> = vec![OK, &data];
        if changes {
            answers.push(&fa);
        }
        answers.extend([OK, &data as &[u8]]);
        if changes {
            answers.push(&fa);
        }
        answers.extend([&status as &[u8], NO_KDF, OK]);
        if changes {
            answers.push(OK);
        }
        answers.extend([&public as &[u8], OK, OK]);
        let confirmation = ["SIGNATURE", "DECRYPTION", "AUTHENTICATION"][slot];
        let confirmation = format!("GENERATE-{confirmation}-KEY");
        let mut fake = Fake::new(&[&confirmation, ADMIN], &answers);
        let text = go(
            &format!(
                "openpgp keys generate {} --algorithm {word} --reader R",
                ["sig", "dec", "aut"][slot]
            ),
            &mut fake,
        )
        .unwrap();
        assert!(text.contains(&print.to_ascii_uppercase()), "{word}: {text}");

        let mut sent = vec![PGP_SELECT.to_vec(), APPLICATION.to_vec()];
        if changes {
            sent.push(ALGORITHMS.to_vec());
        }
        sent.extend([PGP_SELECT.to_vec(), APPLICATION.to_vec()]);
        if changes {
            sent.push(ALGORITHMS.to_vec());
        }
        sent.extend([PGP_STATUS.to_vec(), PGP_KDF.to_vec(), verify_admin()]);
        if changes {
            sent.push(with_data(&[0, 0xda, 0, 0xc1 + tag], &[attributes]));
        }
        sent.push(vec![0, 0x47, 0x80, 0, 2, crt, 0, 0]);
        sent.push(with_data(&[0, 0xda, 0, 0xc7 + tag], &[&hex(print)]));
        sent.push(with_data(
            &[0, 0xda, 0, 0xce + tag],
            &[&60_000_000_u32.to_be_bytes()],
        ));
        assert_eq!(fake.sent(), sent, "{word}");
    }
}

#[test]
fn generate_sets_the_attributes_and_records_the_fingerprint_and_time() {
    generates(
        0,
        "ed25519",
        ED25519,
        &point(&row("ed").public),
        "d46c2f3bbd377d4085d5fd531ac872c425d3f51c",
    );
    generates(
        0,
        "nistp256",
        ECDSA_P256,
        &point(&row("p256").public),
        "7e69e3a71929237c1f7d163c6bdc406db53204d2",
    );
    generates(
        0,
        "rsa2048",
        RSA2048,
        &rsa(&row("rsa").public),
        "1839f4f8a32b378819f9d89035247c219f332e25",
    );
    generates(
        1,
        "cv25519",
        CV25519,
        &point(&hex(CV_POINT)),
        "4a2825017e2085d347108f277ba4f8f16f4d25f8",
    );
    generates(
        1,
        "nistp384",
        ECDH_P384,
        &point(&row("p384").public),
        "c5454e853671d75560fae0a037d5db4acbc00e08",
    );
}

/// A long public key comes in parts.
#[test]
fn generate_follows_61xx_and_shows_what_is_there_before_asking() {
    let old = "00112233445566778899aabbccddeeff00112233";
    let data = application(
        0x34,
        0,
        &[holds(RSA2048, old), empty(CV25519), empty(ED25519)],
    );
    let answer = rsa(&row("rsa").public);
    let (first, rest) = answer.split_at(200);
    let first = [first, &[0x61, 0x00]].concat();
    let mut fake = Fake::new(
        &["GENERATE-SIGNATURE-KEY", ADMIN],
        &[
            OK,
            &data,
            OK,
            &data,
            &status(3, 3),
            NO_KDF,
            OK,
            &first,
            rest,
            OK,
            OK,
        ],
    );
    go(
        "openpgp keys generate sig --algorithm rsa2048 --reader R",
        &mut fake,
    )
    .unwrap();
    let sent = fake.sent();
    assert_eq!(sent[7..9], [GENERATE_SIG.to_vec(), vec![0, 0xc0, 0, 0, 0]]);
    let said = fake.said.join("\n");
    for part in [
        "A signature key IS there now (RSA 2048, generated on the card",
        &old.to_ascii_uppercase(),
        "LOST",
        "admin PIN tries left: 3",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }

    let data = application(0x34, 0, &[empty(RSA2048), empty(CV25519), empty(ED25519)]);
    let mut fake = Fake::new(&["no"], &[OK, &data]);
    let error = go(
        "openpgp keys generate sig --algorithm rsa2048 --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert!(error.contains("not confirmed"), "{error}");
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    assert!(fake.said.join("\n").contains("There is NO signature key"));
}

#[test]
fn generate_refuses_before_any_pin() {
    let slots = [empty(RSA2048), empty(RSA2048), empty(RSA2048)];
    // Not offered for the slot: `FA` has `nistp256` for `sig` only.
    let data = application(0x34, 0, &slots);
    let fa = offered();
    let mut fake = Fake::new(&[], &[OK, &data, &fa]);
    let error = go(
        "openpgp keys generate aut --algorithm nistp256 --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert!(error.contains("it offers: EdDSA ed25519"), "{error}");
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION, ALGORITHMS]);
    // `ECDH` on the curve is not the `ECDSA` a signature key needs.
    let mut fake = Fake::new(&[], &[OK, &data, &fa]);
    let error = go(
        "openpgp keys generate sig --algorithm nistp384 --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert!(error.contains("does not offer nistp384"), "{error}");
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION, ALGORITHMS]);
    // A card that does not let the attributes change.
    let fixed = application(0x30, 0, &slots);
    let mut fake = Fake::new(&[], &[OK, &fixed]);
    go(
        "openpgp keys generate sig --algorithm ed25519 --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    // The wrong kind of curve for the slot, and words that name no command: nothing is opened.
    for words in [
        "openpgp keys generate sig --algorithm cv25519 --reader R",
        "openpgp keys generate aut --algorithm cv25519 --reader R",
        "openpgp keys generate dec --algorithm ed25519 --reader R",
        "openpgp keys generate att --algorithm ed25519 --reader R",
        "openpgp keys generate sig --algorithm rsa1024 --reader R",
        "openpgp keys generate sig --algorithm secp256k1 --reader R",
        "openpgp keys generate sig --reader R",
        "openpgp keys info --reader R",
        "openpgp keys export-public --reader R",
    ] {
        let mut fake = Fake::new(&[], &[]);
        go(words, &mut fake).unwrap_err();
        assert!(!fake.opened(), "{words}");
    }
    // The next option is not taken as a missing user ID, even with a `PIN` waiting.
    let mut fake = Fake::new(&[PIN], &[]);
    go(
        "openpgp keys export-public --user-id --x --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert!(!fake.opened());
}

#[test]
fn generate_stops_if_the_card_changed_and_says_what_a_failure_left() {
    let before = application(0x34, 0, &[empty(RSA2048), empty(CV25519), empty(ED25519)]);
    let after = application(
        0x34,
        0,
        &[holds(RSA2048, CV_PRINT), empty(CV25519), empty(ED25519)],
    );
    let typed = ["GENERATE-SIGNATURE-KEY", ADMIN];
    let command = "openpgp keys generate sig --algorithm rsa2048 --reader R";
    let mut fake = Fake::new(&typed, &[OK, &before, OK, &after]);
    let error = go(command, &mut fake).unwrap_err();
    assert!(error.contains("changed"), "{error}");
    assert_eq!(fake.sent().len(), 4);

    // The admin `PIN` is refused: nothing is written.
    let (three, two) = (status(3, 3), status(3, 2));
    let mut fake = Fake::new(
        &typed,
        &[
            OK,
            &before,
            OK,
            &before,
            &three,
            NO_KDF,
            &[0x69, 0x82],
            &two,
        ],
    );
    let error = go(command, &mut fake).unwrap_err();
    assert!(error.contains("Tries left: 2"), "{error}");
    assert_eq!(fake.sent().last().unwrap(), PGP_STATUS);
    assert!(!fake.sent().iter().any(|c| c[1] == 0x47 || c[1] == 0xda));

    // Generation fails after the attributes changed.
    let ed = before.clone();
    let fa = offered();
    let mut fake = Fake::new(
        &typed,
        &[
            OK,
            &ed,
            &fa,
            OK,
            &ed,
            &fa,
            &three,
            NO_KDF,
            OK,
            OK,
            &[0x6a, 0x80],
        ],
    );
    let error = go(
        "openpgp keys generate sig --algorithm ed25519 --reader R",
        &mut fake,
    )
    .unwrap_err();
    assert!(error.contains("6A80"), "{error}");
    assert!(error.contains("may be gone"), "{error}");
    assert_eq!(fake.sent().last().unwrap(), GENERATE_SIG);

    // The key is there but the fingerprint was not taken.
    let public = rsa(&row("rsa").public);
    let mut fake = Fake::new(
        &typed,
        &[
            OK,
            &before,
            OK,
            &before,
            &three,
            NO_KDF,
            OK,
            &public,
            &[0x69, 0x85],
        ],
    );
    let error = go(command, &mut fake).unwrap_err();
    assert!(error.contains("WAS generated"), "{error}");
    assert_eq!(fake.sent().last().unwrap()[1..4], [0xda, 0, 0xc7]);
    // A key that is not of the slot's size is not hashed.
    let public = rsa(&[0xc1; 128]);
    let mut fake = Fake::new(
        &typed,
        &[OK, &before, OK, &before, &three, NO_KDF, OK, &public],
    );
    let error = go(command, &mut fake).unwrap_err();
    assert!(error.contains("WAS generated"), "{error}");
    assert_eq!(fake.sent().last().unwrap(), GENERATE_SIG);
}

#[test]
fn generate_sends_the_derived_admin_pin_of_a_kdf_card() {
    // Iterated and salted `SHA-256`, count 1024, computed here by `crypto::s2k`, which has its own
    // tests against the card specification's example.
    let kdf = [
        &[0x81, 1, 3, 0x82, 1, 8, 0x83, 4, 0, 0, 4, 0, 0x84, 8][..],
        &[1; 8],
        &[0x86, 8],
        &[3; 8],
        &[0x90, 0x00],
    ]
    .concat();
    let derived = crate::crypto::s2k(crate::crypto::Hash::Sha256, 1024, &[3; 8], ADMIN.as_bytes());
    let data = application(0x34, 0, &[empty(RSA2048), empty(CV25519), empty(ED25519)]);
    let public = rsa(&row("rsa").public);
    let mut fake = Fake::new(
        &["GENERATE-SIGNATURE-KEY", ADMIN],
        &[
            OK,
            &data,
            OK,
            &data,
            &status(3, 3),
            &kdf,
            OK,
            &public,
            OK,
            OK,
        ],
    );
    go(
        "openpgp keys generate sig --algorithm rsa2048 --reader R",
        &mut fake,
    )
    .unwrap();
    assert_eq!(fake.sent()[6], with_data(&[0, 0x20, 0, 0x83], &[&derived]));
}

/// The signature key of a row and the `cv25519` subkey of the fixtures.
fn exporting(attributes: &[u8], once: u8, primary: &Row) -> Vec<u8> {
    application(
        0x34,
        once,
        &[
            holds(attributes, &primary.print),
            holds(CV25519, CV_PRINT),
            empty(ED25519),
        ],
    )
}

#[test]
fn export_public_signs_with_the_card_and_gives_the_block_gpg_accepted() {
    for (kind, attributes, checked) in [
        ("rsa", RSA2048, true),
        ("p256", ECDSA_P256, true),
        ("p384", ECDSA_P384, true),
        ("ed", ED25519, false),
    ] {
        let key = row(kind);
        let public = if kind == "rsa" {
            rsa(&key.public)
        } else {
            point(&key.public)
        };
        let data = exporting(attributes, 0, &key);
        let subkey = point(&hex(CV_POINT));
        let signed = [ok(key.signatures[0].clone()), ok(key.signatures[1].clone())];
        let mut fake = Fake::new(
            &[PIN],
            &[
                OK,
                &data,
                &public,
                &subkey,
                &status(3, 3),
                NO_KDF,
                OK,
                &signed[0],
                OK,
                &signed[1],
            ],
        );
        let text = export(&mut fake).unwrap();
        assert_eq!(text, armor_public_key(&key.block).trim_end(), "{kind}");
        assert_eq!(
            fake.sent(),
            [
                PGP_SELECT.to_vec(),
                APPLICATION.to_vec(),
                READ_SIG.to_vec(),
                READ_DEC.to_vec(),
                PGP_STATUS.to_vec(),
                PGP_KDF.to_vec(),
                verify_signing(),
                sign(&key.inputs[0]),
                // The `PIN` is good for one signature.
                verify_signing(),
                sign(&key.inputs[1]),
            ],
            "{kind}"
        );
        assert!(fake.asked_before_opening());
        let said = fake.said.join("\n");
        assert_eq!(said.contains("cannot check"), !checked, "{kind}: {said}");
        assert!(!said.contains(PIN), "{said}");
    }

    // A card set to keep the `PIN` verified is sent it once.
    let key = row("ed");
    let data = exporting(ED25519, 1, &key);
    let (public, subkey) = (point(&key.public), point(&hex(CV_POINT)));
    let signed = [ok(key.signatures[0].clone()), ok(key.signatures[1].clone())];
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &STAYS_VERIFIED,
            NO_KDF,
            OK,
            &signed[0],
            &signed[1],
        ],
    );
    export(&mut fake).unwrap();
    assert_eq!(
        fake.sent()[6..],
        [verify_signing(), sign(&key.inputs[0]), sign(&key.inputs[1])]
    );
}

#[test]
fn export_public_binds_the_authentication_key_as_a_third_signature() {
    let key = row("ed");
    // The fingerprint of the fixtures' `Ed25519` key is also that of the same key in the
    // authentication slot.
    let slot = holds(ED25519, &key.print);
    let data = application(0x34, 0, &[slot.clone(), empty(CV25519), slot]);
    let public = point(&key.public);
    let signature = ok(vec![1; 64]);
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &public,
            &status(3, 3),
            NO_KDF,
            OK,
            &signature,
            OK,
            &signature,
        ],
    );
    let text = export(&mut fake).unwrap();
    assert!(
        text.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
        "{text}"
    );
    let sent = fake.sent();
    assert_eq!(sent[2..4], [READ_SIG.to_vec(), READ_AUT.to_vec()]);
    assert_eq!(sent.iter().filter(|c| c[1] == 0x2a).count(), 2);
}

/// `GnuPG` and others may have chosen other `ECDH` parameters than the recommended ones.
#[test]
fn export_public_finds_the_ecdh_parameters_the_fingerprint_was_made_with() {
    let key = row("ed");
    let other = holds(CV25519, "0e9ec2b6b5b9cedc4af016839e96622888eceb9a");
    let data = application(
        0x34,
        1,
        &[holds(ED25519, &key.print), other, empty(ED25519)],
    );
    let (public, subkey) = (point(&key.public), point(&hex(CV_POINT)));
    let signature = ok(vec![1; 64]);
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &STAYS_VERIFIED,
            NO_KDF,
            OK,
            &signature,
            &signature,
        ],
    );
    export(&mut fake).unwrap();
}

#[test]
fn export_public_refuses() {
    let key = row("p256");
    let public = point(&key.public);
    let good = holds(ECDSA_P256, &key.print);

    // No signature key, or one whose fingerprint or time does not fit: no `PIN` is sent.
    let wrong_print = holds(ECDSA_P256, CV_PRINT);
    let no_time = Slot {
        time: 0,
        ..good.clone()
    };
    for (slot, part, reads) in [
        (empty(ECDSA_P256), "no signature key", 0),
        (wrong_print, "is not that of its public key", 1),
        (no_time, "no generation time", 0),
    ] {
        let data = application(0x34, 0, &[slot, empty(CV25519), empty(ED25519)]);
        let mut fake = Fake::new(&[PIN], &[OK, &data, &public]);
        let error = export(&mut fake).unwrap_err();
        assert!(error.contains(part), "{part}: {error}");
        assert_eq!(fake.sent().len(), 2 + reads, "{part}");
    }
}

#[test]
fn export_public_stops_at_a_pin_or_signature_that_fails() {
    let key = row("p256");
    let public = point(&key.public);
    let subkey = point(&hex(CV_POINT));
    let data = exporting(ECDSA_P256, 0, &key);
    // A blocked `PIN`, a refused one, and a signature that is not the key's.
    let mut fake = Fake::new(
        &[PIN],
        &[OK, &data, &public, &subkey, &status(0, 3), NO_KDF],
    );
    let error = export(&mut fake).unwrap_err();
    assert!(error.contains("blocked"), "{error}");
    assert!(!fake.sent().iter().any(|c| c[1] == 0x20));

    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &status(3, 3),
            NO_KDF,
            &[0x63, 0xc2],
        ],
    );
    let error = export(&mut fake).unwrap_err();
    assert!(error.contains("tries left: 2"), "{error}");
    assert_eq!(fake.sent().last().unwrap(), &verify_signing());

    let mut forged = key.signatures[0].clone();
    forged[63] ^= 1;
    let forged = ok(forged);
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &status(3, 3),
            NO_KDF,
            OK,
            &forged,
        ],
    );
    let error = export(&mut fake).unwrap_err();
    assert!(error.contains("not one its signature key made"), "{error}");
    assert_eq!(fake.sent().len(), 8);

    // The wait for a touch ran out.
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &status(3, 3),
            NO_KDF,
            OK,
            &[0x69, 0x85],
        ],
    );
    let error = export(&mut fake).unwrap_err();
    assert!(error.contains("6985"), "{error}");

    // An `RSA` signature is checked too.
    let key = row("rsa");
    let data = exporting(RSA2048, 0, &key);
    let public = rsa(&key.public);
    let forged = ok(key.signatures[1].clone());
    let mut fake = Fake::new(
        &[PIN],
        &[
            OK,
            &data,
            &public,
            &subkey,
            &status(3, 3),
            NO_KDF,
            OK,
            &forged,
        ],
    );
    let error = export(&mut fake).unwrap_err();
    assert!(error.contains("not one its signature key made"), "{error}");

    // A user `PIN` or user ID that cannot be, before the card is opened.
    let mut fake = Fake::new(&["12"], &[]);
    export(&mut fake).unwrap_err();
    assert!(!fake.opened());
    for user_id in ["", "  ", "a\nb", &"x".repeat(1025)] {
        let mut fake = Fake::new(&[PIN], &[]);
        run(
            &[
                "openpgp",
                "keys",
                "export-public",
                "--user-id",
                user_id,
                "--reader",
                "R",
            ],
            &mut fake,
        )
        .unwrap_err();
        assert!(!fake.opened(), "{user_id:?}");
    }
}

#[test]
fn key_info_reads_the_slot_and_its_public_key_without_a_pin() {
    let key = row("p256");
    let data = application(
        0x34,
        0,
        &[
            holds(ECDSA_P256, &key.print),
            empty(CV25519),
            empty(ED25519),
        ],
    );
    let counter = ok(tlv(&[0x7a], &tlv(&[0x93], &[0, 1, 2])));
    let public = point(&key.public);
    let mut fake = Fake::new(&[], &[OK, &data, &counter, &public]);
    let text = go("openpgp keys info sig --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION, COUNTER, READ_SIG]);
    for line in [
        "signature key:",
        "  status: generated on the card",
        "  algorithm: ECDSA nistp256",
        &format!("  fingerprint: {}", key.print),
        "  generated: 2023-11-14 22:13:20 UTC",
        "  signatures made: 258",
        "  public point: 04",
        "  fingerprint is that of this public key and time: yes",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }

    let mut fake = Fake::new(&[], &[OK, &data]);
    let text = go("openpgp keys info dec --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [PGP_SELECT, APPLICATION]);
    assert!(text.contains("status: not present"), "{text}");
    assert!(text.contains("algorithm: ECDH cv25519"), "{text}");
}
