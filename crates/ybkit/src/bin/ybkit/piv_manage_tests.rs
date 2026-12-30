//! The `PIV` management command lines over a fake terminal and card: the exact bytes, and that a
//! refusal sends nothing it should not. Every `PIN`, certificate and private key is invented; the
//! management keys are those of published cipher examples.

use std::collections::VecDeque;

use sha2::{Digest, Sha256, Sha384};
use ybkit::piv::auth::ManagementKeyAlgorithm as Management;

use super::card::encrypt_block;
use super::x509;
use crate::admin::{Host, run};
use crate::openpgp::manage::pem;
use crate::pcsc::Transmit;

const NOW: u64 = 1_000_000_000;
const PIN: &str = "246802";
const OK: &[u8] = &[0x90, 0x00];

/// Hexadecimal, spaces ignored.
fn h(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0, "{text}");
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn ok(data: &[u8]) -> Vec<u8> {
    cat(&[data, OK])
}

// `nist:sp800-38a§F.1.1`, `§F.1.3`, `§F.1.5`, the first block of each.
const PLAIN: &str = "6bc1bee22e409f96e93d7e117393172a";
const AES128_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const AES128_OUT: &str = "3ad77bb40d7a3660a89ecaf32466ef97";
const AES192_KEY: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
const AES192_OUT: &str = "bd334f1d6e45f25ff712a214571fa5cc";
const AES256_KEY: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
const AES256_OUT: &str = "f3eed1bdb5d2a03c064b5a7e3db181f8";
// `nist:sp800-67r1` Appendix B.1, three keys, first block.
const TDES_KEY: &str = "0123456789abcdef23456789abcdef01456789abcdef0123";
const TDES_PLAIN: &str = "5468652071756663";
const TDES_OUT: &str = "a826fd8ce53b855f";

struct FakeCard<'a> {
    sent: &'a mut Vec<Vec<u8>>,
    answers: &'a mut VecDeque<Vec<u8>>,
}

impl Transmit for FakeCard<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        self.sent.push(command.to_vec());
        self.answers
            .pop_front()
            .ok_or_else(|| "the fake card has no answer".to_owned())
    }
}

#[derive(Default)]
struct Fake {
    typed: VecDeque<String>,
    said: Vec<String>,
    opened: usize,
    sent: Vec<Vec<u8>>,
    answers: VecDeque<Vec<u8>>,
    random: VecDeque<Vec<u8>>,
    file: Vec<u8>,
    written: Vec<(String, Vec<u8>)>,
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
        self.typed
            .pop_front()
            .ok_or_else(|| "standard input ended; nothing was sent".to_owned())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        panic!("the readers are not listed")
    }

    fn with_card(
        &mut self,
        reader: &str,
        session: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        assert_eq!(reader, "FakeReader");
        self.opened += 1;
        session(&mut FakeCard {
            sent: &mut self.sent,
            answers: &mut self.answers,
        })
    }

    fn now(&self) -> u64 {
        NOW
    }

    fn open_hid(&mut self, _: &str) -> Result<Self::Hid, String> {
        panic!("no HID device is opened")
    }

    fn random(&mut self, buffer: &mut [u8]) -> Result<(), String> {
        let draw = self.random.pop_front().expect("an unexpected random draw");
        assert_eq!(draw.len(), buffer.len(), "the size of a random draw");
        buffer.copy_from_slice(&draw);
        Ok(())
    }

    fn read_file(&mut self, _: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        Ok(zeroize::Zeroizing::new(self.file.clone()))
    }

    fn write_new_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
        self.written.push((path.to_owned(), bytes.to_vec()));
        Ok(())
    }
}

/// What the card is expected to be sent, each with what it answers.
#[derive(Default, Clone)]
struct Script(Vec<(Vec<u8>, Vec<u8>)>);

impl Script {
    fn step(mut self, sent: Vec<u8>, answer: Vec<u8>) -> Self {
        self.0.push((sent, answer));
        self
    }

    /// `SELECT` and `GET VERSION`.
    fn open(version: [u8; 3]) -> Self {
        Self::default()
            .step(h("00 a4 04 00 09 a00000030800001000 00"), OK.to_vec())
            .step(h("00 fd 00 00"), ok(&version))
    }

    /// `GET METADATA` of the management key, `yubico:piv-metadata`'s example with the algorithm.
    fn management(self, algorithm: u8) -> Self {
        let answer = cat(&[&[1, 1, algorithm], &h("02 02 00 01 05 01 00")]);
        self.step(h("00 f7 00 9b"), ok(&answer))
    }

    /// The two commands of single authentication.
    fn authenticate(self, algorithm: u8, challenge: &str, response: &str) -> Self {
        let (challenge, response) = (h(challenge), h(response));
        let n = u8::try_from(challenge.len()).unwrap();
        let request = vec![0, 0x87, algorithm, 0x9b, 4, 0x7c, 2, 0x81, 0];
        let asked = cat(&[&[0x7c, n + 2, 0x81, n], &challenge]);
        let answer = cat(&[
            &[0, 0x87, algorithm, 0x9b, n + 4, 0x7c, n + 2, 0x82, n],
            &response,
        ]);
        self.step(request, ok(&asked)).step(answer, OK.to_vec())
    }

    /// Unlocking a card with a `Triple-DES` management key, after whatever was read.
    fn unlock(self) -> Self {
        self.management(3).authenticate(3, TDES_PLAIN, TDES_OUT)
    }

    /// A 5.7 card, unlocked.
    fn unlocked() -> Self {
        Self::open([5, 7, 4]).unlock()
    }
}

/// Run `ybkit <line> --reader FakeReader` with what is typed and what the card answers.
fn go(line: &str, typed: &[&str], script: &Script, fake: &mut Fake) -> Result<String, String> {
    let mut words: Vec<&str> = line.split(' ').collect();
    words.extend(["--reader", "FakeReader"]);
    fake.typed = typed.iter().map(|&t| t.to_owned()).collect();
    fake.answers = script.0.iter().map(|(_, a)| a.clone()).collect();
    run(&words, fake)
}

/// The same, and require that exactly the script's commands were sent.
fn exact(line: &str, typed: &[&str], script: &Script, fake: &mut Fake) -> Result<String, String> {
    let result = go(line, typed, script, fake);
    let expected: Vec<Vec<u8>> = script.0.iter().map(|(s, _)| s.clone()).collect();
    assert_eq!(fake.sent, expected, "{line}: {result:?}");
    result
}

fn with_file(file: Vec<u8>) -> Fake {
    Fake {
        file,
        ..Fake::default()
    }
}

#[test]
fn a_challenge_is_encrypted_as_the_cipher_examples_show() {
    for (algorithm, key, plain, out) in [
        (Management::Aes128, AES128_KEY, PLAIN, AES128_OUT),
        (Management::Aes192, AES192_KEY, PLAIN, AES192_OUT),
        (Management::Aes256, AES256_KEY, PLAIN, AES256_OUT),
        (Management::TripleDes, TDES_KEY, TDES_PLAIN, TDES_OUT),
    ] {
        assert_eq!(encrypt_block(algorithm, &h(key), &h(plain)), Ok(h(out)));
        // Not one block, or a key of another length: refused.
        assert!(encrypt_block(algorithm, &h(key), &h("0011")).is_err());
        assert!(encrypt_block(algorithm, &h("00"), &h(plain)).is_err());
    }
}

// --- change-management-key ---

#[test]
fn changing_a_triple_des_key_authenticates_sets_and_authenticates_again() {
    let new = "111111111111111122222222222222223333333333333333";
    let response = encrypt_block(Management::TripleDes, &h(new), &h(TDES_PLAIN)).unwrap();
    let response = crate::report::hex(&response);
    let script = Script::unlocked()
        .step(cat(&[&h("00 ff ff ff 1b 03 9b 18"), &h(new)]), OK.to_vec())
        .management(3)
        .authenticate(3, TDES_PLAIN, &response);
    let mut fake = Fake::default();
    let text = exact(
        "piv access change-management-key",
        &["CHANGE-MANAGEMENT-KEY", TDES_KEY, new, new],
        &script,
        &mut fake,
    )
    .unwrap();
    assert!(text.contains("(tdes)"), "{text}");
    assert!(!text.contains("1111") && !fake.said.join(" ").contains("1111"));
}

const NEW_TDES: &str = "111111111111111122222222222222223333333333333333";

/// `GET METADATA` of a `Triple-DES` management key that needs a touch (touch policy `02`).
fn touch_key(script: Script) -> Script {
    script.step(h("00 f7 00 9b"), ok(&h("01 01 03 02 02 00 02 05 01 00")))
}

#[test]
fn a_lost_reply_to_set_management_key_says_to_keep_both_keys() {
    let set = cat(&[&h("00 ff ff ff 1b 03 9b 18"), &h(NEW_TDES)]);
    let script = Script::unlocked().step(set.clone(), Vec::new());
    for last in [None, Some(Vec::new())] {
        let mut fake = Fake::default();
        let words = "piv access change-management-key";
        let typed = ["CHANGE-MANAGEMENT-KEY", TDES_KEY, NEW_TDES, NEW_TDES];
        let mut script = script.clone();
        // No answer at all, or one without a status word.
        match last {
            None => drop(script.0.pop()),
            Some(answer) => script.0.last_mut().unwrap().1 = answer,
        }
        let error = go(words, &typed, &script, &mut fake).unwrap_err();
        assert_eq!(fake.sent.last(), Some(&set));
        assert!(error.contains("may be in force"), "{error}");
        assert!(error.contains("Keep both"), "{error}");
    }
}

#[test]
fn a_touch_requirement_is_not_dropped_without_a_second_word() {
    let line = "piv access change-management-key";
    let look = touch_key(Script::open([5, 7, 4]));
    let mut fake = Fake::default();
    let typed = ["CHANGE-MANAGEMENT-KEY", TDES_KEY, NEW_TDES, NEW_TDES, "yes"];
    let error = exact(line, &typed, &look, &mut fake).unwrap_err();
    assert!(error.contains("not confirmed"), "{error}");
    assert!(fake.said.iter().any(|said| said.contains("needs a touch")));

    let response = encrypt_block(Management::TripleDes, &h(NEW_TDES), &h(TDES_PLAIN)).unwrap();
    let response = crate::report::hex(&response);
    let script = touch_key(Script::open([5, 7, 4]))
        .step(h("00 a4 04 00 09 a00000030800001000 00"), OK.to_vec())
        .step(h("00 fd 00 00"), ok(&[5, 7, 4]));
    let script = touch_key(script)
        .authenticate(3, TDES_PLAIN, TDES_OUT)
        .step(
            cat(&[&h("00 ff ff ff 1b 03 9b 18"), &h(NEW_TDES)]),
            OK.to_vec(),
        )
        .management(3)
        .authenticate(3, TDES_PLAIN, &response);
    let typed = [
        "CHANGE-MANAGEMENT-KEY",
        TDES_KEY,
        NEW_TDES,
        NEW_TDES,
        "DROP-TOUCH",
    ];
    exact(line, &typed, &script, &mut Fake::default()).unwrap();
}

#[test]
fn a_generated_aes_key_is_shown_and_touch_sets_fe() {
    let script = Script::open([5, 7, 4])
        .management(0x0a)
        .authenticate(0x0a, PLAIN, AES192_OUT)
        .step(
            cat(&[&h("00 ff ff fe 23 0c 9b 20"), &h(AES256_KEY)]),
            OK.to_vec(),
        )
        .management(0x0c)
        .authenticate(0x0c, PLAIN, AES256_OUT);
    let mut fake = Fake {
        random: [h(AES256_KEY)].into(),
        ..Fake::default()
    };
    let text = exact(
        "piv access change-management-key --algorithm aes256 --generate --touch",
        &["CHANGE-MANAGEMENT-KEY", AES192_KEY],
        &script,
        &mut fake,
    )
    .unwrap();
    assert!(fake.said.iter().any(|line| line.contains(AES256_KEY)));
    assert!(!text.contains(AES256_KEY));
}

#[test]
fn an_aes_key_is_refused_before_5_4_2_and_the_key_is_not_used() {
    // Before 5.3 there is no metadata and the current key is Triple-DES.
    let script = Script::open([5, 2, 7]);
    let error = exact(
        "piv access change-management-key --algorithm aes128",
        &["CHANGE-MANAGEMENT-KEY", TDES_KEY, AES128_KEY, AES128_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap_err();
    assert!(error.contains("5.4.2"), "{error}");
}

#[test]
fn a_wrong_management_key_stops_after_the_one_answer() {
    let mut script = Script::open([5, 7, 4])
        .step(h("00 f7 00 9a"), ok(&h("01 01 11")))
        .unlock();
    script.0.last_mut().unwrap().1 = h("69 82");
    let error = exact(
        "piv keys delete 9a",
        &["DELETE-KEY", TDES_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap_err();
    assert!(error.contains("wrong"), "{error}");
    assert!(!error.contains(TDES_KEY));
}

#[test]
fn a_key_of_the_wrong_length_is_not_used() {
    let script = Script::open([5, 7, 4]).management(0x0c);
    let error = exact(
        "piv certificates delete 9a",
        &["DELETE-CERTIFICATE", TDES_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap_err();
    assert!(error.contains("aes256"), "{error}");
}

#[test]
fn the_word_default_is_the_factory_key() {
    let factory = h("010203040506070801020304050607080102030405060708");
    let response = encrypt_block(Management::TripleDes, &factory, &h(TDES_PLAIN)).unwrap();
    let response = crate::report::hex(&response);
    let script = Script::open([5, 7, 4])
        .management(3)
        .authenticate(3, TDES_PLAIN, &response)
        .step(h("00 db 3f ff 07 5c 03 5fc105 53 00"), OK.to_vec());
    exact(
        "piv certificates delete 9a",
        &["DELETE-CERTIFICATE", "default"],
        &script,
        &mut Fake::default(),
    )
    .unwrap();
}

// --- set-retries ---

#[test]
fn set_retries_authenticates_verifies_and_sends_fa() {
    let script = Script::unlocked()
        .step(h("00 f7 00 80"), ok(&h("01 01 ff 05 01 01 06 02 05 05")))
        .step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec())
        .step(h("00 fa 05 02"), OK.to_vec());
    let mut fake = Fake::default();
    let text = exact(
        "piv access set-retries 5 2",
        &["RESET-PIN-AND-PUK", TDES_KEY, PIN],
        &script,
        &mut fake,
    )
    .unwrap();
    assert!(text.contains("DEFAULTS"));
    assert!(fake.said.iter().any(|line| line.contains("DEFAULTS")));
}

#[test]
fn a_wrong_pin_shows_the_tries_and_nothing_follows_and_a_blocked_one_is_not_sent() {
    let wrong = Script::unlocked()
        .step(h("00 f7 00 80"), ok(&h("01 01 ff 06 02 03 03")))
        .step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), h("63 c2"));
    let typed = ["RESET-PIN-AND-PUK", TDES_KEY, PIN];
    let line = "piv access set-retries 3 3";
    let error = exact(line, &typed, &wrong, &mut Fake::default()).unwrap_err();
    assert!(
        error.contains("tries left: 2") && !error.contains(PIN),
        "{error}"
    );

    let blocked = Script::unlocked().step(h("00 f7 00 80"), ok(&h("01 01 ff 06 02 03 00")));
    let error = exact(line, &typed, &blocked, &mut Fake::default()).unwrap_err();
    assert!(error.contains("blocked"), "{error}");
}

// --- keys ---

/// An invented point: `04`, then sixty-four bytes.
fn point() -> Vec<u8> {
    let mut point = vec![4];
    point.extend([0xab; 64]);
    point
}

/// The `SubjectPublicKeyInfo` of [`point`] on `P-256`.
fn p256_info() -> Vec<u8> {
    cat(&[
        &h("30 59 30 13 06 07 2a8648ce3d0201 06 08 2a8648ce3d030107 03 42 00"),
        &point(),
    ])
}

#[test]
fn generate_sends_the_template_and_prints_the_public_key() {
    let answer = cat(&[&h("7f49 43 86 41"), &point()]);
    let script = Script::unlocked().step(h("00 47 00 9a 05 ac 03 80 01 11 00"), ok(&answer));
    let text = exact(
        "piv keys generate 9a --algorithm eccp256",
        &["OVERWRITE-KEY", TDES_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap();
    assert_eq!(text, pem::encode_as("PUBLIC KEY", &p256_info()));
}

#[test]
fn generate_with_policies_reads_them_back_and_says_when_they_differ() {
    let answer = cat(&[&h("7f49 43 86 41"), &point()]);
    let script = |policy: &str| {
        Script::unlocked()
            .step(
                h("00 47 00 9c 0b ac 09 80 01 11 aa 01 03 ab 01 02 00"),
                ok(&answer),
            )
            .step(
                h("00 f7 00 9c"),
                ok(&cat(&[&h("01 01 11 02 02"), &h(policy)])),
            )
    };
    let line = "piv keys generate 9c --algorithm eccp256 --pin-policy always --touch-policy always";
    let typed = ["OVERWRITE-KEY", TDES_KEY];
    let text = exact(line, &typed, &script("03 02"), &mut Fake::default()).unwrap();
    assert!(text.starts_with("-----BEGIN PUBLIC KEY-----"), "{text}");
    let error = exact(line, &typed, &script("02 01"), &mut Fake::default()).unwrap_err();
    assert!(error.contains("NOT with the policy"), "{error}");
}

#[test]
fn an_rsa_2048_public_key_and_its_continuation_become_pem() {
    let modulus = [0xc5; 256];
    let answer = cat(&[
        &h("7f49 82 01 09 81 82 01 00"),
        &modulus,
        &h("82 03 010001"),
    ]);
    let script = Script::unlocked()
        .step(
            h("00 47 00 82 05 ac 03 80 01 07 00"),
            cat(&[&answer[..256], &h("61 0e")]),
        )
        .step(h("00 c0 00 00"), ok(&answer[256..]));
    let text = exact(
        "piv keys generate 82",
        &["OVERWRITE-KEY", TDES_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap();
    let info = cat(&[
        &h("30 82 01 22 30 0d 06 09 2a864886f70d010101 05 00 03 82 01 0f 00"),
        &h("30 82 01 0a 02 82 01 01 00"),
        &modulus,
        &h("02 03 010001"),
    ]);
    assert_eq!(text, pem::encode_as("PUBLIC KEY", &info));
}

#[test]
fn info_and_export_read_the_metadata_alone() {
    let data = cat(&[&h("01 01 11 02 02 02 01 03 01 01 04 43 86 41"), &point()]);
    let script = Script::open([5, 7, 4]).step(h("00 f7 00 9a"), ok(&data));
    let text = exact("piv keys info 9a", &[], &script, &mut Fake::default()).unwrap();
    assert!(
        text.contains("algorithm: eccp256")
            && text.contains("PIN policy: Once")
            && text.contains("origin: Generated"),
        "{text}"
    );
    let text = exact("piv keys export 9a", &[], &script, &mut Fake::default()).unwrap();
    assert_eq!(text, pem::encode_as("PUBLIC KEY", &p256_info()));
}

#[test]
fn attest_prints_the_certificate_and_changes_nothing() {
    let der = h("30 03 02 01 05");
    let script = Script::open([5, 7, 4]).step(h("00 f9 9e 00"), ok(&der));
    let text = exact("piv keys attest 9e", &[], &script, &mut Fake::default()).unwrap();
    assert_eq!(text, pem::encode(&der));
    let old = Script::open([4, 2, 0]);
    assert!(exact("piv keys attest 9e", &[], &old, &mut Fake::default()).is_err());
}

#[test]
fn move_and_delete_look_first_then_authenticate_and_send_f6() {
    let script = |look: &str, change: &str| {
        Script::open([5, 7, 4])
            .step(h(look), ok(&h("01 01 11")))
            .unlock()
            .step(h(change), OK.to_vec())
    };
    for (line, word, look, change) in [
        ("piv keys move 9a 82", "MOVE-KEY", "9a", "00 f6 82 9a"),
        ("piv keys delete 9c", "DELETE-KEY", "9c", "00 f6 ff 9c"),
        (
            "piv keys delete f9",
            "DELETE-ATTESTATION-KEY",
            "f9",
            "00 f6 ff f9",
        ),
    ] {
        let look = format!("00 f7 00 {look}");
        exact(
            line,
            &[word, TDES_KEY],
            &script(&look, change),
            &mut Fake::default(),
        )
        .unwrap();
    }
    // No key there, or firmware without the command: the management key is not used.
    let empty = Script::open([5, 7, 4]).step(h("00 f7 00 9d"), h("6a 88"));
    let typed = ["DELETE-KEY", TDES_KEY];
    assert!(exact("piv keys delete 9d", &typed, &empty, &mut Fake::default()).is_err());
    let old = Script::open([5, 4, 3]);
    assert!(exact("piv keys delete 9d", &typed, &old, &mut Fake::default()).is_err());
}

/// `ECPrivateKey` of an invented scalar on `P-256`.
fn ec_key() -> Vec<u8> {
    cat(&[
        &h("30 31 02 01 01 04 20"),
        &[0x11; 32],
        &h("a0 0a 06 08 2a8648ce3d030107"),
    ])
}

#[test]
fn an_ec_private_key_is_imported_with_tag_06() {
    let script = Script::unlocked()
        .step(
            cat(&[&h("00 fe 11 9d 25 06 20"), &[0x11; 32], &h("aa 01 02")]),
            OK.to_vec(),
        )
        .step(
            h("00 f7 00 9d"),
            ok(&cat(&[&h("01 01 11 02 02 02 01 04 43 86 41"), &point()])),
        );
    for file in [
        ec_key(),
        pem::encode_as("EC PRIVATE KEY", &ec_key()).into_bytes(),
    ] {
        let text = exact(
            "piv keys import 9d key.pem --pin-policy once",
            &["OVERWRITE-KEY", TDES_KEY],
            &script,
            &mut with_file(file),
        )
        .unwrap();
        assert!(text.contains("imported into slot 9d"), "{text}");
        assert!(!text.contains("PRIVATE"));
    }
}

#[test]
fn an_rsa_private_key_is_filled_to_half_the_modulus_and_chained() {
    let modulus = [0xc3; 128];
    // p, q, dP, dQ, qInv: the second is one byte short and is filled.
    let values: [Vec<u8>; 5] = [
        vec![0xd1; 64],
        vec![0x52; 63],
        vec![0x53; 64],
        vec![0x54; 64],
        vec![0x55; 64],
    ];
    let mut body = x509::integer(&[0]);
    body.extend(x509::integer(&modulus));
    body.extend(x509::integer(&[1, 0, 1]));
    body.extend(x509::integer(&[0x77; 128]));
    for value in &values {
        body.extend(x509::integer(value));
    }
    let key = x509::tlv(0x30, &[&body]);
    let algorithm = h("30 0d 06 09 2a864886f70d010101 05 00");
    let pkcs8 = x509::tlv(
        0x30,
        &[&x509::integer(&[0]), &algorithm, &x509::tlv(0x04, &[&key])],
    );
    let data = cat(&[
        &h("01 40"),
        &values[0],
        &h("02 40 00"),
        &values[1],
        &h("03 40"),
        &values[2],
        &h("04 40"),
        &values[3],
        &h("05 40"),
        &values[4],
    ]);
    assert_eq!(data.len(), 330);
    let found = cat(&[
        &h("01 01 06 04 81 88 81 81 80"),
        &modulus,
        &h("82 03 010001"),
    ]);
    let script = Script::unlocked()
        .step(cat(&[&h("10 fe 06 9a ff"), &data[..255]]), OK.to_vec())
        .step(cat(&[&h("00 fe 06 9a 4b"), &data[255..]]), OK.to_vec())
        .step(h("00 f7 00 9a"), ok(&found));
    exact(
        "piv keys import 9a key.pem",
        &["OVERWRITE-KEY", TDES_KEY],
        &script,
        &mut with_file(pem::encode_as("PRIVATE KEY", &pkcs8).into_bytes()),
    )
    .unwrap();
}

#[test]
fn a_private_key_file_that_cannot_be_read_sends_nothing() {
    for file in [
        b"not a key".to_vec(),
        pem::encode_as("ENCRYPTED PRIVATE KEY", &h("30 03 02 01 00")).into_bytes(),
        h("30 05 02 01 01 04 00"),
    ] {
        let mut fake = with_file(file);
        assert!(go("piv keys import 9a k", &[], &Script::default(), &mut fake).is_err());
        assert_eq!((fake.opened, fake.said.len()), (0, 0));
    }
}

/// [`ec_key`] with a public key field holding `point`.
fn ec_key_with(point: &[u8]) -> Vec<u8> {
    let curve = x509::tlv(0xa0, &[&h("06 08 2a8648ce3d030107")]);
    let public = x509::tlv(0xa1, &[&x509::tlv(0x03, &[&[0], point])]);
    let version = x509::integer(&[1]);
    let scalar = x509::tlv(0x04, &[&[0x11; 32]]);
    x509::tlv(0x30, &[&version, &scalar, &curve, &public])
}

#[test]
fn a_compressed_public_point_is_refused_before_anything_is_written() {
    let compressed = cat(&[&[2], &[0xab; 32]]);
    let short = cat(&[&[4], &[0xab; 63]]);
    for point in [compressed, short] {
        let mut fake = with_file(ec_key_with(&point));
        let typed = ["OVERWRITE-KEY", TDES_KEY];
        let error = go(
            "piv keys import 9a k",
            &typed,
            &Script::default(),
            &mut fake,
        )
        .unwrap_err();
        assert!(error.contains("uncompressed"), "{error}");
        assert_eq!((fake.opened, fake.said.len()), (0, 0));
    }
    let mut fake = with_file(ec_key_with(&point()));
    let error = go("piv keys import 9a k", &[], &Script::default(), &mut fake).unwrap_err();
    assert!(fake.said.len() > 1, "{error}");
}

#[test]
fn a_file_with_two_private_keys_is_refused_before_anything_is_written() {
    let one = pem::encode_as("EC PRIVATE KEY", &ec_key());
    for second in [
        "EC PRIVATE KEY",
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ] {
        let other = pem::encode_as(second, &ec_key());
        for file in [
            format!("{one}\n{other}\n"),
            format!("\u{feff}{other}\n{one}\n"),
        ] {
            let mut fake = with_file(file.into_bytes());
            let typed = ["OVERWRITE-KEY", TDES_KEY];
            let line = "piv keys import 9a k";
            let error = go(line, &typed, &Script::default(), &mut fake).unwrap_err();
            assert!(error.contains("more than one private key"), "{error}");
            assert_eq!((fake.opened, fake.said.len()), (0, 0));
        }
    }
}

// --- certificates ---

#[test]
fn export_reads_the_object_of_each_slot_and_takes_the_certificate_out() {
    let der = h("30 03 02 01 05");
    let answer = cat(&[&h("53 0c 70 05"), &der, &h("71 01 00 fe 00")]);
    for (slot, tag) in [
        ("9a", "5fc105"),
        ("9c", "5fc10a"),
        ("9d", "5fc10b"),
        ("9e", "5fc101"),
        ("82", "5fc10d"),
        ("95", "5fc120"),
        ("f9", "5fff01"),
    ] {
        let script = Script::open([5, 7, 4]).step(
            cat(&[&h("00 cb 3f ff 05 5c 03"), &h(tag), &h("00")]),
            ok(&answer),
        );
        let line = format!("piv certificates export {slot}");
        let text = exact(&line, &[], &script, &mut Fake::default()).unwrap();
        assert_eq!(text, pem::encode(&der), "{slot}");
    }
    let get = h("00 cb 3f ff 05 5c 03 5fc105 00");
    let compressed = cat(&[&h("53 0c 70 05"), &der, &h("71 01 01 fe 00")]);
    for answer in [ok(&compressed), h("6a 82")] {
        let script = Script::open([5, 7, 4]).step(get.clone(), answer);
        let line = "piv certificates export 9a";
        assert!(exact(line, &[], &script, &mut Fake::default()).is_err());
    }
}

#[test]
fn a_long_certificate_is_stored_in_chained_parts_and_a_refused_part_ends_it() {
    let der = (400..600)
        .map(pem::sample)
        .find(|der| der.len() == 600)
        .expect("a certificate of 600 bytes");
    let data = cat(&[
        &h("5c 03 5fc105 53 82 02 61 70 82 02 58"),
        &der,
        &h("71 01 00 fe 00"),
    ]);
    assert_eq!(data.len(), 618);
    let first = cat(&[&h("10 db 3f ff ff"), &data[..255]]);
    let script = Script::unlocked()
        .step(first.clone(), OK.to_vec())
        .step(cat(&[&h("10 db 3f ff ff"), &data[255..510]]), OK.to_vec())
        .step(cat(&[&h("00 db 3f ff 6c"), &data[510..]]), OK.to_vec());
    let typed = ["OVERWRITE-CERTIFICATE", TDES_KEY];
    let line = "piv certificates import 9a c.der";
    exact(line, &typed, &script, &mut with_file(der.clone())).unwrap();

    let refused = Script::unlocked().step(first, h("6a 84"));
    let error = exact(line, &typed, &refused, &mut with_file(der)).unwrap_err();
    assert!(error.contains("6A84"), "{error}");
}

#[test]
fn delete_puts_an_empty_object_and_the_attestation_object_holds_the_certificate_alone() {
    let script = Script::unlocked().step(h("00 db 3f ff 07 5c 03 5fc10a 53 00"), OK.to_vec());
    exact(
        "piv certificates delete 9c",
        &["DELETE-CERTIFICATE", TDES_KEY],
        &script,
        &mut Fake::default(),
    )
    .unwrap();
    let der = pem::sample(0);
    let content = x509::tlv(0x70, &[&der]);
    let data = cat(&[&h("5c 03 5fff01"), &x509::tlv(0x53, &[&content])]);
    let header = [0, 0xdb, 0x3f, 0xff, u8::try_from(data.len()).unwrap()];
    let script = Script::unlocked().step(cat(&[&header, &data]), OK.to_vec());
    exact(
        "piv certificates import f9 c.der",
        &["REPLACE-ATTESTATION-CERTIFICATE", TDES_KEY],
        &script,
        &mut with_file(der),
    )
    .unwrap();
}

/// `CN=A`.
const NAME: &str = "30 0c 31 0a 30 08 06 03 550403 0c 01 41";
/// A `P-256` key pair made from an invented scalar, for signatures that verify.
fn signing_key(scalar: u8) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[scalar; 32]).unwrap()
}

fn signing_point(scalar: u8) -> Vec<u8> {
    let key = signing_key(scalar);
    key.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn signing_info(scalar: u8) -> Vec<u8> {
    cat(&[
        &h("30 59 30 13 06 07 2a8648ce3d0201 06 08 2a8648ce3d030107 03 42 00"),
        &signing_point(scalar),
    ])
}

/// The `DER` signature of that key over a `SHA-256` digest.
fn signature_of(scalar: u8, digest: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let signature: p256::ecdsa::Signature = signing_key(scalar).sign_prehash(digest).unwrap();
    signature.to_der().as_bytes().to_vec()
}

/// `GENERAL AUTHENTICATE` over `digest` in `slot`, answered with `signature`.
fn signs(script: Script, slot: u8, digest: &[u8], signature: &[u8]) -> Script {
    let answer = x509::tlv(0x7c, &[&x509::tlv(0x82, &[signature])]);
    let command = cat(&[
        &[0, 0x87, 0x11, slot, 0x26],
        &h("7c 24 82 00 81 20"),
        digest,
        &h("00"),
    ]);
    script.step(command, ok(&answer))
}

/// `PUT DATA` of `data`, in the parts it takes.
fn put(mut script: Script, data: &[u8]) -> Script {
    let parts: Vec<&[u8]> = data.chunks(255).collect();
    for (at, part) in parts.iter().enumerate() {
        let class = if at + 1 < parts.len() { 0x10 } else { 0 };
        let header = [class, 0xdb, 0x3f, 0xff, u8::try_from(part.len()).unwrap()];
        script = script.step(cat(&[&header, part]), OK.to_vec());
    }
    script
}

/// The body of the certificate `CN=A` for one day from [`NOW`], serial all `ff`.
fn certificate_body(info: &[u8]) -> Vec<u8> {
    x509::tlv(
        0x30,
        &[
            &h("02 10 7f ffffffffffffffffffffffffffffff"),
            &h("30 0a 06 08 2a8648ce3d040302"),
            &h(NAME),
            // 2001-09-09 01:46:40 and a day later, as `UTCTime`.
            &h("30 1e 17 0d"),
            b"010909014640Z",
            &h("17 0d"),
            b"010910014640Z",
            &h(NAME),
            info,
        ],
    )
}

fn signed(body: &[u8], signature: &[u8]) -> Vec<u8> {
    let algorithm = h("30 0a 06 08 2a8648ce3d040302");
    x509::tlv(
        0x30,
        &[body, &algorithm, &x509::tlv(0x03, &[&[0], signature])],
    )
}

#[test]
fn a_self_signed_certificate_is_signed_after_the_pin_and_stored() {
    let body = certificate_body(&signing_info(0x11));
    let digest = Sha256::digest(&body);
    let signature = signature_of(0x11, &digest);
    let certificate = signed(&body, &signature);
    let found = cat(&[&h("01 01 11 04 43 86 41"), &signing_point(0x11)]);
    let script = Script::open([5, 7, 4])
        .step(h("00 f7 00 9a"), ok(&found))
        .unlock()
        .step(h("00 f7 00 80"), ok(&h("01 01 ff 06 02 03 03")))
        .step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec());
    let content = cat(&[&x509::tlv(0x70, &[&certificate]), &h("71 01 00 fe 00")]);
    let data = cat(&[&h("5c 03 5fc105"), &x509::tlv(0x53, &[&content])]);
    let script = put(signs(script, 0x9a, &digest, &signature), &data);
    let mut fake = Fake {
        random: [vec![0xff; 16]].into(),
        ..Fake::default()
    };
    let text = exact(
        "piv certificates generate 9a --subject CN=A --valid-days 1",
        &["OVERWRITE-CERTIFICATE", TDES_KEY, PIN],
        &script,
        &mut fake,
    )
    .unwrap();
    assert_eq!(text, pem::encode(&certificate));
}

#[test]
fn a_public_key_file_of_another_key_overwrites_nothing_before_5_3() {
    // The slot signs with one key; the file holds another.
    let file = pem::encode_as("PUBLIC KEY", &signing_info(0x22)).into_bytes();
    let body = certificate_body(&signing_info(0x22));
    let digest = Sha256::digest(&body);
    let script = Script::open([5, 2, 4])
        .authenticate(3, TDES_PLAIN, TDES_OUT)
        .step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec());
    let script = signs(script, 0x9a, &digest, &signature_of(0x11, &digest));
    let mut fake = Fake {
        random: [vec![0xff; 16]].into(),
        file: file.clone(),
        ..Fake::default()
    };
    let line = "piv certificates generate 9a pub --subject CN=A --valid-days 1";
    let typed = ["OVERWRITE-CERTIFICATE", TDES_KEY, PIN];
    let error = exact(line, &typed, &script, &mut fake).unwrap_err();
    assert!(error.contains("does not verify"), "{error}");

    let body = cat(&[
        &h("30 6e 02 01 00"),
        &h(NAME),
        &signing_info(0x22),
        &h("a0 00"),
    ]);
    let digest = Sha256::digest(&body);
    let script =
        Script::open([5, 2, 4]).step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec());
    let script = signs(script, 0x9e, &digest, &signature_of(0x11, &digest));
    let line = "piv certificates request 9e pub --subject CN=A";
    let error = exact(line, &[PIN], &script, &mut with_file(file)).unwrap_err();
    assert!(error.contains("does not verify"), "{error}");
}

#[test]
fn a_request_is_signed_with_the_pin_and_no_management_key() {
    let body = cat(&[
        &h("30 6e 02 01 00"),
        &h(NAME),
        &signing_info(0x11),
        &h("a0 00"),
    ]);
    let digest = Sha256::digest(&body);
    let signature = signature_of(0x11, &digest);
    let signing = |script: Script| {
        let script = script.step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec());
        signs(script, 0x9e, &digest, &signature)
    };
    let expected = pem::encode_as("CERTIFICATE REQUEST", &signed(&body, &signature));
    let found = cat(&[&h("01 01 11 04 43 86 41"), &signing_point(0x11)]);
    let new = signing(
        Script::open([5, 7, 4])
            .step(h("00 f7 00 9e"), ok(&found))
            .step(h("00 f7 00 80"), ok(&h("01 01 ff"))),
    );
    let line = "piv certificates request 9e --subject CN=A";
    let text = exact(line, &[PIN], &new, &mut Fake::default()).unwrap();
    assert_eq!(text, expected);
    // Before 5.3 the key comes from the file alone.
    let old = signing(Script::open([5, 2, 4]));
    let line = "piv certificates request 9e pub.pem --subject CN=A";
    let file = pem::encode_as("PUBLIC KEY", &signing_info(0x11)).into_bytes();
    let text = exact(line, &[PIN], &old, &mut with_file(file)).unwrap();
    assert_eq!(text, expected);
}

#[test]
fn a_signature_is_checked_for_each_kind_of_key() {
    use super::certs::verifies;
    let subject = |der: &[u8]| x509::read_public_key_info(der).unwrap();
    // `PKCS #1 v1.5` with `SHA-256` over `abc`, by a 1024-bit key made for this test and thrown
    // away.
    let modulus = h(
        "c9d6778b61f74e407c2e57382d8820319c23eb3a5693d0afe383217f923e246e\
                     2320c93f93648815cd120f2178e9a65643a480e78a3c5531f5bbfec216b7923d\
                     1c4e309df396004c981ad6828b0591001c51753b43a01db58f9e7b91c75e54a9\
                     6325beb47134fbeaa70f8deece21b997b72895f01289759b414b00e3da4e1a11",
    );
    let signature = h(
        "19308875d5d611efdde4c5eaa84fd0274f0a9d03478bc73a79b23dba353578a3\
                       23c0ff626ade13f671e33f5f908b14849fd3e7ce71be4bfe466e943425ce4c8b\
                       da12d8fea75b40bd83264f080eec1f707cbb58851bd8ec88221e199fe4a5091e\
                       737c12ea59a53734afa5a4a81b09e21b2af2bdf3f6239f6714c7cbd7018754d1",
    );
    let sequence = |parts: &[&[u8]]| x509::tlv(0x30, parts);
    let algorithm = h("30 0d 06 09 2a864886f70d010101 05 00");
    let key = sequence(&[&x509::integer(&modulus), &h("02 03 010001")]);
    let rsa = subject(&sequence(&[&algorithm, &x509::tlv(0x03, &[&[0], &key])]));
    assert!(verifies(&rsa, b"abc", &signature));
    assert!(!verifies(&rsa, b"abd", &signature));
    let mut other = signature.clone();
    other[100] ^= 1;
    assert!(!verifies(&rsa, b"abc", &other));
    assert!(!verifies(&rsa, b"abc", &[0xff; 128]));

    let p384 = |scalar: u8| {
        use p384::ecdsa::signature::hazmat::PrehashSigner;
        let key = p384::ecdsa::SigningKey::from_slice(&[scalar; 48]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let signature: p384::ecdsa::Signature = key.sign_prehash(&Sha384::digest(b"abc")).unwrap();
        let algorithm = h("30 10 06 07 2a8648ce3d0201 06 05 2b81040022");
        let info = sequence(&[&algorithm, &x509::tlv(0x03, &[&[0], point.as_bytes()])]);
        (info, signature.to_der().as_bytes().to_vec())
    };
    let ((info, signature), (_, other)) = (p384(0x11), p384(0x22));
    assert!(verifies(&subject(&info), b"abc", &signature));
    assert!(!verifies(&subject(&info), b"abc", &other));
}

#[test]
fn a_public_key_file_that_is_not_the_slots_key_stops_before_the_pin() {
    let mut other = p256_info();
    *other.last_mut().unwrap() ^= 1;
    let found = cat(&[&h("01 01 11 04 43 86 41"), &point()]);
    let script = Script::open([5, 7, 4]).step(h("00 f7 00 9a"), ok(&found));
    let line = "piv certificates request 9a pub --subject CN=A";
    let error = exact(line, &[PIN], &script, &mut with_file(other)).unwrap_err();
    assert!(error.contains("not the key"), "{error}");
}

#[test]
fn rsa_and_p384_are_signed_over_what_their_algorithms_name() {
    let subject = |der: &[u8]| x509::read_public_key_info(der).unwrap();
    let rsa = cat(&[
        &h("30 82 01 22 30 0d 06 09 2a864886f70d010101 05 00 03 82 01 0f 00"),
        &h("30 82 01 0a 02 82 01 01 00"),
        &[0xc5; 256],
        &h("02 03 010001"),
    ]);
    // `RFC 8017` §9.2: 00 01, `FF`, 00, `DigestInfo`. 202 bytes of `FF` for 2048 bits.
    let block = cat(&[
        &h("00 01"),
        &[0xff; 202],
        &h("00 3031300d060960864801650304020105000420"),
        &Sha256::digest(b"abc"),
    ]);
    assert_eq!(super::certs::to_be_signed(&subject(&rsa), b"abc"), block);
    let p384 = cat(&[
        &h("30 76 30 10 06 07 2a8648ce3d0201 06 05 2b81040022 03 62 00 04"),
        &[0xcd; 96],
    ]);
    assert_eq!(
        super::certs::to_be_signed(&subject(&p384), b"abc"),
        Sha384::digest(b"abc").to_vec()
    );
}

#[test]
fn a_name_is_encoded_last_part_first() {
    // `RFC 4514` §2.1: the string starts with the last of the sequence. `\,` is a comma.
    let name = cat(&[
        &h("30 1a 31 0b 30 09 06 03 550406 13 02 7365"),
        &h("31 0b 30 09 06 03 550403 0c 02 2c62"),
    ]);
    assert_eq!(x509::name("CN=\\,b,C=se"), Ok(name));
    for bad in [
        "", "A", "CN=", "CN=a+O=b", "XX=a", "C=swe", "CN= a", "CN=a ", "CN=a,", "CN=a\\",
    ] {
        assert!(x509::name(bad).is_err(), "{bad:?}");
    }
}

// --- objects ---

#[test]
fn objects_are_read_and_written_by_name_or_tag() {
    let script =
        Script::open([5, 7, 4]).step(h("00 cb 3f ff 05 5c 03 5fc102 00"), ok(&h("53 03 aabbcc")));
    for name in ["chuid", "5fc102"] {
        let line = format!("piv objects export {name}");
        let text = exact(&line, &[], &script, &mut Fake::default()).unwrap();
        assert_eq!(text, "aabbcc");
    }
    let script = Script::open([5, 7, 4])
        .step(h("00 f7 00 80"), ok(&h("01 01 ff")))
        .step(h("00 20 00 80 08 32 34 36 38 30 32 ff ff"), OK.to_vec())
        .step(h("00 cb 3f ff 05 5c 03 5fc109 00"), ok(&h("53 02 0102")));
    let mut fake = Fake::default();
    let text = exact("piv objects export printed out", &[PIN], &script, &mut fake).unwrap();
    assert_eq!(fake.written, [("out".to_owned(), vec![1, 2])]);
    assert!(!text.contains("0102"));
    // What the PIN protects is not printed.
    let mut fake = Fake::default();
    let line = "piv objects export printed";
    assert!(go(line, &[PIN], &Script::default(), &mut fake).is_err());
    assert_eq!(fake.opened, 0);

    let script =
        Script::unlocked().step(h("00 db 3f ff 0a 5c 03 5fc102 53 03 aabbcc"), OK.to_vec());
    let typed = ["OVERWRITE-OBJECT", TDES_KEY];
    let line = "piv objects import chuid f";
    exact(line, &typed, &script, &mut with_file(h("aabbcc"))).unwrap();
    for name in ["printed", "discovery", "bitgt"] {
        let mut fake = with_file(h("aa"));
        let line = format!("piv objects import {name} f");
        assert!(go(&line, &typed, &Script::default(), &mut fake).is_err());
        assert_eq!(fake.opened, 0, "{name}");
    }
    // The factory attestation certificate asks for its own word.
    for name in ["attestation", "5fff01"] {
        let mut fake = with_file(x509::tlv(0x70, &[&pem::sample(0)]));
        let line = format!("piv objects import {name} f");
        let error = go(&line, &typed, &Script::default(), &mut fake).unwrap_err();
        assert!(error.contains("not confirmed"), "{error}");
        assert_eq!(fake.opened, 0, "{name}");
    }
}

#[test]
fn only_a_certificate_is_stored_where_certificates_are_read_without_a_pin() {
    let wrapped = |der: &[u8]| x509::tlv(0x70, &[der]);
    let mut files = Vec::new();
    for der in pem::not_certificates() {
        files.push(("piv certificates import 9a f", der.clone()));
        files.push(("piv certificates import f9 f", der.clone()));
        files.push(("piv objects import authentication f", wrapped(&der)));
        files.push(("piv objects import 5fc10d f", wrapped(&der)));
        files.push(("piv objects import attestation f", der));
    }
    let good = wrapped(&pem::sample(0));
    let [key, ..] = pem::not_certificates();
    for after in [
        wrapped(&pem::sample(0)),
        x509::tlv(0x71, &[&[1]]),
        x509::tlv(0xfe, &[&key]),
        x509::tlv(0x72, &[&key]),
    ] {
        files.push(("piv objects import signature f", cat(&[&good, &after])));
    }
    for (line, file) in files {
        let mut fake = with_file(file);
        let error = go(line, &[], &Script::default(), &mut fake).unwrap_err();
        assert!(error.contains("certificate"), "{line}: {error}");
        assert_eq!((fake.opened, fake.said.len()), (0, 0), "{line}: {error}");
    }
    let whole = cat(&[&good, &h("71 01 00 fe 00")]);
    let mut fake = with_file(whole);
    let line = "piv objects import signature f";
    let error = go(line, &["yes"], &Script::default(), &mut fake).unwrap_err();
    assert!(error.contains("not confirmed"), "{error}");
}

// --- refusals ---

#[test]
fn without_the_confirmation_word_nothing_is_opened() {
    for line in [
        "piv access change-management-key",
        "piv access set-retries 3 3",
        "piv keys generate 9a",
        "piv keys generate f9",
        "piv keys import 9a k",
        "piv keys move 9a 9c",
        "piv keys delete 9a",
        "piv keys delete f9",
        "piv certificates import 9a c",
        "piv certificates import f9 c",
        "piv certificates delete 9a",
        "piv certificates delete f9",
        "piv certificates generate 9a --subject CN=A",
        "piv objects import chuid c",
    ] {
        // A certificate for the certificate commands, a key for the import.
        let file = if line.contains("keys import") {
            ec_key()
        } else {
            pem::sample(0)
        };
        let file = if line.contains("objects import") {
            x509::tlv(0x70, &[&pem::sample(0)])
        } else {
            file
        };
        let mut fake = with_file(file);
        let typed = ["yes", TDES_KEY, PIN];
        let error = go(line, &typed, &Script::default(), &mut fake).unwrap_err();
        assert!(error.contains("not confirmed"), "{line}: {error}");
        assert_eq!((fake.opened, fake.typed.len()), (0, 2), "{line}");
    }
}

#[test]
fn a_bad_key_or_pin_opens_nothing_and_is_not_repeated() {
    for (line, typed) in [
        ("piv keys delete 9a", vec!["DELETE-KEY", "abcd"]),
        ("piv keys delete 9a", vec!["DELETE-KEY", ""]),
        (
            "piv access set-retries 3 3",
            vec!["RESET-PIN-AND-PUK", TDES_KEY, "12345"],
        ),
        (
            "piv access change-management-key",
            vec!["CHANGE-MANAGEMENT-KEY", TDES_KEY, AES128_KEY, AES192_KEY],
        ),
        (
            "piv certificates request 9a --subject CN=A",
            vec!["123456789"],
        ),
    ] {
        let mut fake = Fake::default();
        let error = go(line, &typed, &Script::default(), &mut fake).unwrap_err();
        assert_eq!(fake.opened, 0, "{line}: {error}");
        let last = typed.last().unwrap();
        assert!(last.is_empty() || !error.contains(last), "{error}");
    }
}

#[test]
fn other_command_lines_are_refused_without_asking_for_anything() {
    for line in [
        "piv access set-retries 0 3",
        "piv access set-retries 3 256",
        "piv access change-management-key --generate",
        "piv access change-management-key 010203",
        "piv keys generate 9b",
        "piv keys generate 96",
        "piv keys generate 9a --algorithm ed25519",
        "piv keys generate 9a --pin-policy",
        "piv certificates generate 9a --subject --valid-days",
        "piv keys generate 9a --pin-policy once --pin-policy never",
        "piv keys move 9a 9a",
        "piv keys move f9 9a",
        "piv keys move 9a f9",
        "piv keys attest f9",
        "piv certificates generate f9 --subject CN=A",
        "piv certificates generate 9a",
        "piv certificates generate 9a --subject CN=A --valid-days 0",
        "piv certificates request 9a --subject CN=A --valid-days 3",
        "piv objects export 9a",
        "piv objects export 5fc100",
    ] {
        let mut fake = Fake::default();
        let result = go(line, &[], &Script::default(), &mut fake);
        assert!(result.is_err(), "{line}");
        assert_eq!((fake.opened, fake.said.len()), (0, 0), "{line}");
    }
}
