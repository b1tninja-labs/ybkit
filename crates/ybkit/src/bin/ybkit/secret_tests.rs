//! The commands that derive something from a password or `PIN`, over the fakes, byte for byte.
//!
//! The expected bytes were computed outside this program (Python's `hashlib` and `cryptography`
//! libraries and a `CBOR` writer of its own) from the inputs written here: the key pairs of
//! `RFC 5903` §8.1 and the salts and count of the `KDF` example of `gnupg:openpgp-card` §4.3.2.
//! Every name, `PIN` and password is invented.

use super::{Event, Fake, NOW, OK, PGP_KDF, PGP_SELECT, PGP_STATUS, go, status, with_data};
use crate::cbor::{Value, encode};
use crate::crypto::tests::{DEVICE_X, DEVICE_Y, PLATFORM_PRIVATE, hex};

// --- OATH ---

pub(super) const OATH_SELECT: &[u8] = &[0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1];
const SET_CODE: [u8; 4] = [0, 0x03, 0, 0];
/// `HMAC-SHA1` of the applet's challenge `01` to `08` with the key of `sesame-old` salted with
/// `ABCDEFGH`, and of the platform's challenge, eight times `11`.
pub(super) const ANSWER_SHA1: &str = "162e17b2e83e89711e15a9e74f17aabeb0452eca";
pub(super) const PROOF_SHA1: &str = "6ee54572813be064aee51c1b7b9f144fb8fe0ad6";

/// The answer to `SELECT`: a challenge when locked, and the algorithm entry when given.
pub(super) fn selected(locked: bool, algorithm: Option<u8>) -> Vec<u8> {
    let mut answer = vec![0x79, 3, 5, 7, 4, 0x71, 8];
    answer.extend(b"ABCDEFGH");
    if locked {
        answer.extend([0x74, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    }
    if let Some(byte) = algorithm {
        answer.extend([0x7b, 1, byte]);
    }
    answer.extend([0x90, 0x00]);
    answer
}

/// The data of a `VALIDATE` answer that proves the key.
pub(super) fn proved(response: &str) -> Vec<u8> {
    let response = hex(response);
    let mut answer = vec![0x75, u8::try_from(response.len()).unwrap()];
    answer.extend(response);
    answer.extend([0x90, 0x00]);
    answer
}

pub(super) fn validate(response: &str) -> Vec<u8> {
    let response = hex(response);
    let length = u8::try_from(response.len()).unwrap();
    with_data(
        &[0, 0xa3, 0, 0],
        &[&[0x75, length], &response, &[0x74, 8], &[0x11; 8]],
    )
}

/// `SET CODE` with the key, the challenge (eight times `22`) and its `HMAC-SHA1`.
fn set_code(key: &str, response: &str) -> Vec<u8> {
    with_data(
        &SET_CODE,
        &[
            &[0x73, 17, 0x01],
            &hex(key),
            &[0x74, 8],
            &[0x22; 8],
            &[0x75, 20],
            &hex(response),
        ],
    )
}

fn oath(typed: &[&str], answers: &[&[u8]]) -> Fake {
    let mut fake = Fake::new(typed, answers);
    fake.random = [vec![0x11; 8], vec![0x22; 8]].into();
    fake
}

#[test]
fn a_protected_application_is_unlocked_with_validate_for_each_hash() {
    let cases = [
        (None, ANSWER_SHA1, PROOF_SHA1),
        (Some(1), ANSWER_SHA1, PROOF_SHA1),
        (
            Some(2),
            "e182465d969d0c23f6cf0c54a229c754271619f98f7e33759083dde19b322e2e",
            "3bf45272aa9cfd16e65e527c38f8cbf9a410ce43d0d443f18bf81dc6584b5f46",
        ),
        (
            Some(3),
            "36234f1b24d66108877b71b49e6676b40aef75e0304a36cdca360afe59dbcaf8\
             1dc80a0cd0f7aceb20b4a7d51d0df4e2d786322d588e9ad1f13459f7e70aeaa4",
            "5e3f13734860ee6e7770c2616e3b894c907118cd7d5971733c7516224879729e\
             c0c7fdd8c1df0e3e499569c80c3ea8a5650b0ee4b168f9ed188292af7d546467",
        ),
    ];
    for (algorithm, response, proof) in cases {
        let listed = [0x72, 2, 0x21, b'a', 0x90, 0x00];
        let select = selected(true, algorithm);
        let mut fake = oath(
            &["sesame-old"],
            &[&select, &select, &proved(proof), &listed],
        );
        let text = go("oath accounts list --reader R", &mut fake).unwrap();
        assert_eq!(text, "a  (TOTP, HmacSha1)", "{algorithm:?}");
        assert_eq!(
            fake.sent(),
            [
                OATH_SELECT,
                OATH_SELECT,
                &validate(response),
                &[0, 0xa1, 0, 0]
            ],
            "{algorithm:?}"
        );
        // The password is typed between the two connections.
        let log = fake.log.borrow();
        assert_eq!(log[2], Event::Line);
        assert!(matches!(log[3], Event::Open(_)));
    }
}

#[test]
fn codes_of_a_protected_application_follow_the_unlock() {
    let select = selected(true, None);
    let all = [0x71, 1, b'a', 0x76, 5, 6, 0, 0, 0x30, 0x39, 0x90, 0x00];
    let mut fake = oath(
        &["sesame-old"],
        &[&select, &select, &proved(PROOF_SHA1), &all],
    );
    let text = go("oath accounts code --reader R", &mut fake).unwrap();
    assert_eq!(text, "a  012345");
    let calculate = with_data(&[0, 0xa4, 0, 1], &[&[0x74, 8], &(NOW / 30).to_be_bytes()]);
    assert_eq!(fake.sent()[3], calculate);
}

#[test]
fn nothing_follows_a_validate_that_fails_either_way() {
    let select = selected(true, None);
    let mut wrong = proved(PROOF_SHA1);
    wrong[2] ^= 1;
    for (answer, words) in [
        (vec![0x6a, 0x80], "6A80"),
        (vec![0x69, 0x84], "password is probably wrong"),
        (wrong, "did not prove"),
    ] {
        for command in [
            "oath accounts list --reader R",
            "oath accounts code --reader R",
            "oath access change --reader R",
            "oath access change --clear --reader R",
        ] {
            let typed: &[&str] = if command.contains("--clear") {
                &["REMOVE-OATH-PASSWORD", "sesame-old"]
            } else if command.contains("accounts") {
                &["sesame-old"]
            } else {
                &[
                    "SET-OATH-PASSWORD",
                    "sesame-old",
                    "sesame-new",
                    "sesame-new",
                ]
            };
            let mut fake = oath(typed, &[&select, &select, &answer, OK]);
            let error = go(command, &mut fake).unwrap_err();
            assert!(error.contains(words), "{command}: {error}");
            assert_eq!(fake.sent().len(), 3, "{command}");
            assert!(!error.contains("sesame"), "{error}");
        }
    }
}

#[test]
fn a_password_is_set_with_a_derived_key_and_a_proof() {
    let open = selected(false, None);
    let mut fake = oath(
        &["SET-OATH-PASSWORD", "sesame-new", "sesame-new"],
        &[&open, &open, OK],
    );
    go("oath access change --reader R", &mut fake).unwrap();
    let set = set_code(
        "27f48f11f4d9af214a74b88764dd7fe9",
        "7d7c4d736a429de9bdcab6b5cc1098d32639f0ff",
    );
    assert_eq!(fake.sent(), [OATH_SELECT, OATH_SELECT, &set]);
    let everything = fake.said.join("\n");
    assert!(everything.contains("cannot be recovered"), "{everything}");
    assert!(!everything.contains("sesame"), "{everything}");
}

#[test]
fn a_password_is_changed_after_validate_and_removed_the_same_way() {
    let locked = selected(true, None);
    let ok = proved(PROOF_SHA1);
    let mut fake = oath(
        &[
            "SET-OATH-PASSWORD",
            "sesame-old",
            "sesame-new",
            "sesame-new",
        ],
        &[&locked, &locked, &ok, OK],
    );
    go("oath access change --reader R", &mut fake).unwrap();
    let set = set_code(
        "27f48f11f4d9af214a74b88764dd7fe9",
        "7d7c4d736a429de9bdcab6b5cc1098d32639f0ff",
    );
    let check = validate(ANSWER_SHA1);
    assert_eq!(fake.sent(), [OATH_SELECT, OATH_SELECT, &check, &set]);

    let mut fake = oath(
        &["REMOVE-OATH-PASSWORD", "sesame-old"],
        &[&locked, &locked, &ok, OK],
    );
    go("oath access change --clear --reader R", &mut fake).unwrap();
    let remove = [&SET_CODE[..], &[2, 0x73, 0]].concat();
    assert_eq!(fake.sent(), [OATH_SELECT, OATH_SELECT, &check, &remove]);

    // A refusal of `SET CODE` is named.
    let mut fake = oath(
        &["REMOVE-OATH-PASSWORD", "sesame-old"],
        &[&locked, &locked, &ok, &[0x69, 0x84]],
    );
    let error = go("oath access change --clear --reader R", &mut fake).unwrap_err();
    assert!(
        error.ends_with("6984: the applet calculates another response"),
        "{error}"
    );
}

#[test]
fn a_password_that_cannot_be_used_is_not_sent() {
    let locked = selected(true, None);
    let open = selected(false, None);
    let unknown = selected(true, Some(9));
    let long = "a".repeat(1025);
    let cases: [(&str, &[u8], &[&str], usize); 7] = [
        ("oath accounts list", &locked, &[], 1),
        ("oath accounts list", &locked, &[""], 1),
        ("oath accounts list", &unknown, &["sesame-old"], 2),
        (
            "oath access change",
            &open,
            &["SET-OATH-PASSWORD", "", ""],
            1,
        ),
        (
            "oath access change",
            &open,
            &["SET-OATH-PASSWORD", "sesame-a", "sesame-b"],
            1,
        ),
        (
            "oath access change",
            &open,
            &["SET-OATH-PASSWORD", &long, &long],
            1,
        ),
        (
            "oath access change --clear",
            &open,
            &["REMOVE-OATH-PASSWORD"],
            1,
        ),
    ];
    for (command, select, typed, sends) in cases {
        let mut fake = oath(typed, &[select, select, OK, OK]);
        go(&format!("{command} --reader R"), &mut fake).unwrap_err();
        assert_eq!(fake.sent().len(), sends, "{command} {typed:?}");
        assert!(fake.sent().iter().all(|sent| sent == OATH_SELECT));
    }
}

#[test]
fn nothing_about_the_oath_password_is_sent_without_its_word() {
    let locked = selected(true, None);
    let cases = [
        ("oath access change", "SET-OATH-PASSWORD"),
        ("oath access change --clear", "REMOVE-OATH-PASSWORD"),
    ];
    for (command, word) in cases {
        // Nothing, a word in the wrong case, and the word of the other command.
        for typed in [
            "",
            &word.to_lowercase(),
            "ERASE-OATH",
            cases.iter().find(|c| c.1 != word).unwrap().1,
        ] {
            let mut fake = oath(&[typed, "sesame-old"], &[&locked, &locked, OK]);
            let error = go(&format!("{command} --reader R"), &mut fake).unwrap_err();
            assert_eq!(
                error, "not confirmed; nothing was sent",
                "{command} {typed}"
            );
            assert!(fake.sent().is_empty(), "{command} {typed}");
            assert!(fake.said.iter().any(|l| l.contains(word)), "{command}");
        }
    }
}

// --- FIDO ---

/// The `CTAP` requests a `HID` device was sent, joined from their packets.
pub(super) fn requests(fake: &Fake) -> Vec<Vec<u8>> {
    let mut all: Vec<(usize, Vec<u8>)> = Vec::new();
    for report in fake.sent() {
        assert_eq!((report.len(), report[0]), (65, 0));
        let packet = &report[1..];
        match packet[4] {
            0x86 => {}
            0x90 => {
                assert_eq!(packet[..4], [0, 0, 0, 3]);
                let length = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
                all.push((length, packet[7..].to_vec()));
            }
            sequence => {
                let (_, data) = all.last_mut().unwrap();
                assert_eq!(usize::from(sequence), (data.len() - 57) / 59);
                data.extend_from_slice(&packet[5..]);
            }
        }
    }
    all.into_iter()
        .map(|(length, mut data)| {
            data.truncate(length);
            data
        })
        .collect()
}

pub(super) fn map(members: Vec<(u64, Value<'_>)>) -> Value<'_> {
    Value::Map(
        members
            .into_iter()
            .map(|(key, value)| (Value::Unsigned(key), value))
            .collect(),
    )
}

pub(super) fn named<'a>(members: Vec<(&'a str, Value<'a>)>) -> Value<'a> {
    Value::Map(
        members
            .into_iter()
            .map(|(key, value)| (Value::Text(key), value))
            .collect(),
    )
}

/// A successful answer with this `CBOR`.
pub(super) fn ok(value: &Value<'_>) -> Vec<u8> {
    [vec![0], encode(value)].concat()
}

/// A `getInfo` answer: versions, options, protocols and what else is given.
pub(super) fn get_info(
    options: &[(&str, bool)],
    protocols: &[u64],
    more: Vec<(u64, Value<'_>)>,
) -> Vec<u8> {
    let versions = Value::Array(vec![Value::Text("FIDO_2_0"), Value::Text("FIDO_2_1_PRE")]);
    let options = named(
        options
            .iter()
            .map(|&(name, set)| (name, Value::Bool(set)))
            .collect(),
    );
    let protocols = Value::Array(protocols.iter().map(|&n| Value::Unsigned(n)).collect());
    let mut members = vec![(1, versions), (4, options), (6, protocols)];
    members.extend(more);
    ok(&map(members))
}

pub(super) fn retries(left: u64) -> Vec<u8> {
    ok(&map(vec![(3, Value::Unsigned(left))]))
}

/// The answer to `getKeyAgreement`: the responder's public point of `RFC 5903` §8.1.
pub(super) fn key_agreement() -> Vec<u8> {
    let (x, y) = (hex(DEVICE_X), hex(DEVICE_Y));
    let cose = Value::Map(vec![
        (Value::Unsigned(1), Value::Unsigned(2)),
        (Value::Unsigned(3), Value::Negative(24)),
        (Value::Negative(0), Value::Unsigned(1)),
        (Value::Negative(1), Value::Bytes(&x)),
        (Value::Negative(2), Value::Bytes(&y)),
    ]);
    ok(&map(vec![(1, cose)]))
}

pub(super) fn fido(typed: &[&str], replies: Vec<Vec<u8>>, ivs: &[u8]) -> Fake {
    let mut fake = Fake::new(typed, &[]);
    fake.replies = replies.into();
    fake.random = std::iter::once(hex(PLATFORM_PRIVATE))
        .chain(ivs.iter().map(|&byte| vec![byte; 16]))
        .collect();
    fake
}

/// The platform's `keyAgreement` member, `03` and the `COSE_Key` of `RFC 5903`'s initiator.
const PLATFORM_KEY: &str = "03a501020338182001215820dad0b65394221cf9b051e1feca5787d098dfe637\
     fc90b9ef945d0c37725811802258205271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";

pub(super) fn request(before: &str, after: &str) -> Vec<u8> {
    hex(&format!("{before}{PLATFORM_KEY}{after}"))
}

#[test]
fn a_first_pin_is_set_with_each_protocol() {
    let p1 = request(
        "06a501010203",
        "0450a6159403e2159b1e854b39c5de68dfd205584019eac36c594cbcf29d422bb238f7165750a7674c0742184d\
         531ab8012417535983f22c0262da63bed30e13b317016ebae307019373aeffa696476b09116d5779",
    );
    let p2 = request(
        "06a501020203",
        "045820bc7178039c472fb2c88be414ea9f6c005e196d44752b39fff49e5fa482f32810055850a1a1a1a1a1a1a1\
         a1a1a1a1a1a1a1a1a1e8f1de2a8c5a28ae889caf050b50020a4c73aaf80bcec2feeb59999e66478dd682d4b2bd\
         6777cdea8a26fafcf54bcb6ad231689141292def0c170294021309f0",
    );
    for (offered, ivs, agreement, set) in [
        (&[1][..], &[][..], "06a201010202", p1),
        (&[1, 2][..], &[0xa1][..], "06a201020202", p2),
    ] {
        let replies = vec![
            get_info(&[("clientPin", false)], offered, vec![]),
            key_agreement(),
            vec![0],
        ];
        let mut fake = fido(&["SET-FIDO-PIN", "135790", "135790"], replies, ivs);
        let text = go("fido access change-pin --device d", &mut fake).unwrap();
        assert_eq!(text, "the FIDO PIN is set");
        assert_eq!(requests(&fake), [vec![4], hex(agreement), set]);
        assert!(fake.said.iter().any(|l| l.contains("first FIDO PIN")));
    }
}

#[test]
fn a_first_pin_is_not_set_without_its_word() {
    for typed in ["", "set-fido-pin", "135790"] {
        let replies = vec![get_info(&[("clientPin", false)], &[2], vec![])];
        let mut fake = fido(&[typed, "135790", "135790"], replies, &[1]);
        let error = go("fido access change-pin --device d", &mut fake).unwrap_err();
        assert!(
            error.starts_with("not confirmed; no PIN was sent"),
            "{error}"
        );
        assert_eq!(requests(&fake), [vec![4]]);
        assert_eq!(fake.typed.len(), 2);
        assert!(fake.said.iter().any(|l| l.contains("until such a reset")));
    }
}

#[test]
fn a_pin_is_changed_with_each_protocol_after_the_tries_are_shown() {
    let p1 = request(
        "06a601010204",
        "04506e0168b9a42dcad99dc60b9f8936cbb305584019eac36c594cbcf29d422bb238f7165750a7674c0742184d\
         531ab8012417535983f22c0262da63bed30e13b317016ebae307019373aeffa696476b09116d577906500565cc\
         9558a7c656682752979b637eae",
    );
    let p2 = request(
        "06a601020204",
        "045820be0c88c06cef5b1dba3461c22d4a6bbbe0ac71f6e0c09f18832641433b0c5c6a055850b2b2b2b2b2b2b2\
         b2b2b2b2b2b2b2b2b20bc102ae7bd459816f61b83dcebe9b6e92456dcd948abe502f0a528ae6095cfff32ac12f\
         67694848235fda33185a2bdadee8482c24e587e342ac0b1283ba0eea065820a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
         a1a1064d1cc17c43eddd222d8c6e250f9e22",
    );
    for (protocol, ivs, agreement, change) in [
        (1, &[][..], "06a201010202", p1),
        (2, &[0xa1, 0xb2][..], "06a201020202", p2),
    ] {
        let replies = vec![
            get_info(&[("clientPin", true)], &[protocol], vec![]),
            retries(8),
            key_agreement(),
            vec![0],
        ];
        let mut fake = fido(&["2468", "135790", "135790"], replies, ivs);
        let text = go("fido access change-pin --device d", &mut fake).unwrap();
        assert_eq!(text, "the FIDO PIN is changed");
        assert_eq!(
            requests(&fake),
            [vec![4], hex("06a10201"), hex(agreement), change]
        );
        assert!(fake.said.contains(&"FIDO PIN tries left: 8".to_owned()));
    }
}

#[test]
fn a_wrong_current_pin_is_tried_once_and_the_tries_are_read_again() {
    for (status, words) in [(0x31, "wrong PIN"), (0x34, "unplug")] {
        let replies = vec![
            get_info(&[("clientPin", true)], &[2], vec![]),
            retries(8),
            key_agreement(),
            vec![status],
            retries(7),
        ];
        let mut fake = fido(&["2468", "135790", "135790"], replies, &[1, 2]);
        let error = go("fido access change-pin --device d", &mut fake).unwrap_err();
        assert!(error.contains(words), "{error}");
        assert!(error.ends_with("Tries left: 7"), "{error}");
        let sent = requests(&fake);
        assert_eq!(sent.len(), 5);
        assert_eq!(sent[4], hex("06a10201"));
        assert!(!error.contains("2468"), "{error}");
    }
}

/// The replies, what is typed, how many requests go out, and words of the error.
type Refusal<'a> = (Vec<Vec<u8>>, Vec<&'a str>, usize, &'a str);
/// Options, whether a `PIN` change is forced, and words of the error.
type Unlisted<'a> = (&'a [(&'a str, bool)], bool, &'a str);

#[test]
fn no_pin_leaves_before_everything_checkable_is_checked() {
    let set: &[(&str, bool)] = &[("clientPin", true)];
    let forced = || vec![(0x0c, Value::Bool(true))];
    let longer = || vec![(0x0d, Value::Unsigned(8))];
    let long = "1".repeat(64);
    let cycle = ok(&map(vec![(3, Value::Unsigned(5)), (4, Value::Bool(true))]));
    let cases: Vec<Refusal<'_>> = vec![
        (vec![get_info(&[], &[2], vec![])], vec![], 1, "no FIDO PIN"),
        (vec![get_info(set, &[3], vec![])], vec![], 1, "protocol"),
        (
            vec![get_info(set, &[2], vec![]), retries(0)],
            vec![],
            2,
            "blocked",
        ),
        (
            vec![get_info(set, &[2], vec![]), cycle],
            vec![],
            2,
            "unplugged",
        ),
        (
            vec![get_info(set, &[2], vec![]), retries(8)],
            vec!["123"],
            2,
            "printable ASCII",
        ),
        (
            vec![get_info(set, &[2], vec![]), retries(8)],
            vec!["2468", "p\u{e9}1234", "p\u{e9}1234"],
            2,
            "printable ASCII",
        ),
        (
            vec![get_info(set, &[2], vec![]), retries(8)],
            vec!["2468", &long, &long],
            2,
            "63",
        ),
        (
            vec![get_info(set, &[2], longer()), retries(8)],
            vec!["2468", "1357901", "1357901"],
            2,
            "8 to 63",
        ),
        (
            vec![get_info(set, &[2], vec![]), retries(8)],
            vec!["2468", "135790", "135791"],
            2,
            "differ",
        ),
        (
            vec![get_info(set, &[2], forced()), retries(8)],
            vec!["135790", "135790", "135790"],
            2,
            "different PIN",
        ),
    ];
    for (replies, typed, sends, words) in cases {
        let mut fake = fido(&typed, replies, &[1, 2]);
        let error = go("fido access change-pin --device d", &mut fake).unwrap_err();
        assert!(error.contains(words), "{words}: {error}");
        assert_eq!(requests(&fake).len(), sends, "{words}");
    }
}

#[test]
fn a_public_key_that_is_not_on_the_curve_gets_no_pin() {
    let mut bad = key_agreement();
    *bad.last_mut().unwrap() ^= 1;
    let replies = vec![
        get_info(&[("clientPin", true)], &[2], vec![]),
        retries(8),
        bad,
    ];
    let mut fake = fido(&["2468", "135790", "135790"], replies, &[]);
    let error = go("fido access change-pin --device d", &mut fake).unwrap_err();
    assert!(error.contains("P-256"), "{error}");
    assert_eq!(requests(&fake).len(), 3);
}

/// `credential id`, user and relying party of one credential.
pub(super) fn entry(name: &str, id: u8, total: Option<u64>) -> Vec<u8> {
    let (user, credential) = ([id; 4], [id + 1; 3]);
    let mut members = vec![
        (
            6,
            named(vec![
                ("id", Value::Bytes(&user)),
                ("name", Value::Text(name)),
                ("displayName", Value::Text("A\u{1b}")),
            ]),
        ),
        (
            7,
            named(vec![
                ("id", Value::Bytes(&credential)),
                ("type", Value::Text("public-key")),
            ]),
        ),
    ];
    if let Some(total) = total {
        members.push((9, Value::Unsigned(total)));
    }
    ok(&map(members))
}

/// The hash of `example.test`, and of the second relying party.
pub(super) const PARTY: &str = "9b263fbcb589853137b33ddcafa5bcc5403464ead4da766d0f819348bf8d472c";

pub(super) fn party(id: &str, hash: &[u8], total: Option<u64>) -> Vec<u8> {
    let mut members = vec![
        (3, named(vec![("id", Value::Text(id))])),
        (4, Value::Bytes(hash)),
    ];
    if let Some(total) = total {
        members.push((5, Value::Unsigned(total)));
    }
    ok(&map(members))
}

fn counts(existing: u64) -> Vec<u8> {
    ok(&map(vec![
        (1, Value::Unsigned(existing)),
        (2, Value::Unsigned(20)),
    ]))
}

/// The encrypted token, thirty-two times `5a`, under each protocol.
pub(super) const TOKEN_ONE: &str =
    "f0ec24242ef3abf8502e419eef7524b4aac48ecc4e9a4c9a0e77444266fa0533";
pub(super) const TOKEN_TWO: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b27262f9423d5b287847aa09f7aba570c3\
                         3b2538e33ad200f7b6e997ce98a2b776";

pub(super) fn token(encrypted: &str) -> Vec<u8> {
    ok(&map(vec![(2, Value::Bytes(&hex(encrypted)))]))
}

struct Listing {
    options: &'static [(&'static str, bool)],
    protocol: u64,
    encrypted: &'static str,
    get_token: Vec<u8>,
    /// The sub-commands 1, 2 and 4 as sent.
    metadata: &'static str,
    parties: &'static str,
    credentials: &'static str,
    command: u8,
}

#[test]
fn credentials_are_listed_with_the_command_and_token_the_key_offers() {
    let cases = [
        Listing {
            options: &[
                ("clientPin", true),
                ("credMgmt", true),
                ("pinUvAuthToken", true),
                ("credentialMgmtPreview", true),
            ],
            protocol: 2,
            encrypted: TOKEN_TWO,
            get_token: request(
                "06a501020209",
                "065820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1064d1cc17c43eddd222d8c6e250f9e220904",
            ),
            metadata: "0aa301010302045820d135461faae19c2be32a6ae43db70d12e1c6666a5756c6cad05426e621\
                       7cc1c6",
            parties: "0aa301020302045820e434e3e5b00ff7f5cee416e79ea8f37ee8412270ba41fa4dc9d1c76972\
                      b16260",
            credentials: "0aa4010402a10158209b263fbcb589853137b33ddcafa5bcc5403464ead4da766d0f819348\
                          bf8d472c03020458207ab42fbf598a6f30531f85818d85bd868a7126c5743a08189416e8a7\
                          e63e6023",
            command: 0x0a,
        },
        Listing {
            options: &[("clientPin", true), ("credentialMgmtPreview", true)],
            protocol: 1,
            encrypted: TOKEN_ONE,
            get_token: request("06a401010205", "06500565cc9558a7c656682752979b637eae"),
            metadata: "41a3010103010450d135461faae19c2be32a6ae43db70d12",
            parties: "41a3010203010450e434e3e5b00ff7f5cee416e79ea8f37e",
            credentials: "41a4010402a10158209b263fbcb589853137b33ddcafa5bcc5403464ead4da766d0f819348\
                          bf8d472c030104507ab42fbf598a6f30531f85818d85bd86",
            command: 0x41,
        },
    ];
    for case in cases {
        let replies = vec![
            get_info(case.options, &[case.protocol], vec![]),
            retries(8),
            key_agreement(),
            token(case.encrypted),
            counts(3),
            party("example.test", &hex(PARTY), Some(2)),
            party("b.test", &[1; 32], None),
            entry("ann", 0x10, Some(2)),
            entry("bob", 0x20, None),
            entry("cat", 0x30, Some(1)),
        ];
        let ivs: &[u8] = if case.protocol == 2 { &[0xa1] } else { &[] };
        let mut fake = fido(&["2468"], replies, ivs);
        let text = go("fido credentials list --device d", &mut fake).unwrap();
        assert_eq!(
            text,
            "discoverable credentials: 3 (room for about 20 more)\n\
             example.test  user: ann  display name: A\\u{1b}  user id: 10101010  credential id: \
             111111\n\
             example.test  user: bob  display name: A\\u{1b}  user id: 20202020  credential id: \
             212121\n\
             b.test  user: cat  display name: A\\u{1b}  user id: 30303030  credential id: 313131"
        );
        let sent = requests(&fake);
        let command = case.command;
        let agreement = format!("06a2010{}0202", case.protocol);
        assert_eq!(sent.len(), 10);
        assert_eq!(sent[..2], [vec![4], hex("06a10201")]);
        assert_eq!(sent[2], hex(&agreement));
        assert_eq!(sent[3], case.get_token);
        assert_eq!(sent[4], hex(case.metadata));
        assert_eq!(sent[5], hex(case.parties));
        assert_eq!(sent[6], [command, 0xa1, 1, 3]);
        assert_eq!(sent[7], hex(case.credentials));
        assert_eq!(sent[8], [command, 0xa1, 1, 5]);
        // The second relying party: the same request with its hash, authenticated again.
        assert_eq!(sent[9][..7], [command, 0xa4, 1, 4, 2, 0xa1, 1]);
        assert_eq!(sent[9][9..41], [1; 32]);
    }
}

#[test]
fn listing_stops_at_the_counts_when_there_is_none_or_the_pin_is_wrong() {
    let options = &[
        ("clientPin", true),
        ("credMgmt", true),
        ("pinUvAuthToken", true),
    ];
    let start = |answer| {
        vec![
            get_info(options, &[2], vec![]),
            retries(8),
            key_agreement(),
            answer,
        ]
    };
    let mut replies = start(token(TOKEN_TWO));
    replies.push(counts(0));
    let mut fake = fido(&["2468"], replies, &[0xa1]);
    let text = go("fido credentials list --device d", &mut fake).unwrap();
    assert_eq!(text, "discoverable credentials: 0 (room for about 20 more)");
    assert_eq!(requests(&fake).len(), 5);

    let mut replies = start(vec![0x31]);
    replies.push(retries(7));
    let mut fake = fido(&["2468"], replies, &[0xa1]);
    let error = go("fido credentials list --device d", &mut fake).unwrap_err();
    assert!(error.ends_with("Tries left: 7"), "{error}");
    assert_eq!(requests(&fake).len(), 5);
}

#[test]
fn a_key_that_cannot_list_is_asked_for_no_pin() {
    let cases: [Unlisted<'_>; 4] = [
        (&[("clientPin", true)], false, "does not list"),
        (
            &[("clientPin", true), ("credMgmt", true)],
            false,
            "does not list",
        ),
        (
            &[("clientPin", false), ("credentialMgmtPreview", true)],
            false,
            "none is set",
        ),
        (
            &[("clientPin", true), ("credentialMgmtPreview", true)],
            true,
            "changed first",
        ),
    ];
    for (options, forced, words) in cases {
        let more = vec![(0x0c, Value::Bool(forced))];
        let mut fake = fido(&["2468"], vec![get_info(options, &[2], more)], &[]);
        let error = go("fido credentials list --device d", &mut fake).unwrap_err();
        assert!(error.contains(words), "{error}");
        assert_eq!(requests(&fake), [vec![4]]);
        assert!(!fake.log.borrow().contains(&Event::Line));
    }
}

// --- OpenPGP with a KDF ---

/// The `KDF` object of the card specification's example, with `hash` and `count` as given.
fn kdf(hash: u8, count: u32) -> Vec<u8> {
    let mut object = vec![0x81, 1, 3, 0x82, 1, hash, 0x83, 4];
    object.extend(count.to_be_bytes());
    object.extend([0x84, 8]);
    object.extend(b"01234567");
    object.extend([0x86, 8]);
    object.extend(b"ABCDEFGH");
    object.extend([0x90, 0x00]);
    object
}

const SHA256: u8 = 8;
const SHA512: u8 = 10;
const COUNT: u32 = 100_000;
/// `123456` and `654321` with the user salt, `12345678` with the admin salt, under `SHA-256`.
const USER_OLD: &str = "773784a602b6c81e3f092f4d7d00e17cc822d88f7360fcf2d2ef2d9d901f44b6";
const USER_NEW: &str = "1d77f68c5b95929812aae9c6530bb3b50f5f6717916f50ccbbe5f4991ffe10c2";
const ADMIN: &str = "2675d6164a0d4827d1d00c7eea620d015c00030a1cab38b4d0dd600b27dc9630";

#[test]
fn a_kdf_card_is_sent_derived_values() {
    let object = kdf(SHA256, COUNT);
    let mut fake = Fake::new(
        &["123456", "654321", "654321"],
        &[OK, &status(3, 3), &object, OK],
    );
    go("openpgp change-pin --reader R", &mut fake).unwrap();
    let change = with_data(&[0, 0x24, 0, 0x81], &[&hex(USER_OLD), &hex(USER_NEW)]);
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF, &change]);

    let mut fake = Fake::new(
        &["12345678", "654321", "654321"],
        &[OK, &status(0, 3), &object, OK, OK],
    );
    go("openpgp unblock-pin --reader R", &mut fake).unwrap();
    let verify = with_data(&[0, 0x20, 0, 0x83], &[&hex(ADMIN)]);
    let set = with_data(&[0, 0x2c, 2, 0x81], &[&hex(USER_NEW)]);
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &verify, &set]
    );

    let mut fake = Fake::new(
        &["ERASE-OPENPGP", "12345678"],
        &[OK, &status(3, 3), &object, OK, OK, OK],
    );
    go("openpgp reset --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent()[3], verify);
}

#[test]
fn a_sha_512_kdf_sends_64_bytes_of_each() {
    let object = kdf(SHA512, COUNT);
    let mut fake = Fake::new(
        &["123456", "654321", "654321"],
        &[OK, &status(3, 3), &object, OK],
    );
    go("openpgp change-pin --reader R", &mut fake).unwrap();
    let old = hex(
        "9cb102d4452e431f9338c837ac67d713794d3ca93b03d53f9e08216a83b61ec6\
                   c0fcae8f416cb8ad7d180a46dab0c48e7e6a5f2a533d62555fd66f99f0dce34f",
    );
    let new = hex(
        "9c73b81968042039c0e546b3bab09c6a78c5575fe5f55bef2906b2c08dc82e90\
                   78e74c8e757ff52e75ae8ad1d13d0b0d10fff3ea8b1a37f191b9f42a17ea59bc",
    );
    let change = with_data(&[0, 0x24, 0, 0x81], &[&old, &new]);
    assert_eq!(change[4], 128);
    assert_eq!(fake.sent()[3], change);
}

#[test]
fn a_derived_value_too_long_for_the_user_pin_stops_the_unblock_before_the_admin_pin() {
    // The user `PIN` takes 32 bytes, the admin `PIN` 127: a `SHA-512` value fits only the latter.
    let status: &[u8] = &[0, 32, 127, 127, 0, 0, 3, 0x90, 0x00];
    let object = kdf(SHA512, COUNT);
    let mut fake = Fake::new(
        &["12345678", "654321", "654321"],
        &[OK, status, &object, OK, OK],
    );
    let error = go("openpgp unblock-pin --reader R", &mut fake).unwrap_err();
    assert!(error.contains("at most 32"), "{error}");
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF]);
}

#[test]
fn a_kdf_that_cannot_be_followed_gets_no_pin() {
    let short_card: &[u8] = &[0, 32, 127, 32, 3, 0, 3, 0x90, 0x00];
    // Salt for the user only.
    let no_admin_salt = [
        &[0x81, 1, 3, 0x82, 1, 8, 0x83, 4, 0, 1, 0, 0, 0x84, 8][..],
        b"01234567",
        &[0x90, 0x00],
    ]
    .concat();
    let cases: [(&[u8], Vec<u8>, &str); 4] = [
        (short_card, kdf(SHA512, COUNT), "at most 32"),
        (&status(3, 3), kdf(SHA256, 65_011_713), "more than"),
        (&status(3, 3), kdf(9, COUNT), "KDF object"),
        (&status(3, 3), no_admin_salt, "KDF"),
    ];
    for (tries, object, words) in cases {
        let mut fake = Fake::new(&["123456", "654321", "654321"], &[OK, tries, &object, OK]);
        let error = go("openpgp change-pin --reader R", &mut fake).unwrap_err();
        assert!(error.contains(words), "{words}: {error}");
        assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF], "{words}");
    }
}
