//! The `fido` commands that write, `verify-pin`, `config reset` and `oath accounts code` of named
//! accounts, over the fakes, byte for byte. The token the fake key gives is 32 times `5a`; each
//! `pinUvAuthParam` expected here was computed outside this program with Python's `hmac` over the
//! message `fido:ctap-2.3` describes. Every name, `PIN` and id is invented.

use super::secrets::{
    OATH_SELECT, PARTY, PROOF_SHA1, TOKEN_ONE, TOKEN_TWO, entry, fido, get_info, key_agreement, ok,
    party, proved, request, requests, retries, selected, token,
};
use super::{Event, Fake, NOW, OK, go, with_data};
use crate::cbor::Value;
use crate::crypto::tests::hex;

/// The encrypted `PIN` hash of `2468` under protocol two, `IV` of `a1`, as `pinHashEnc`.
const HASH_TWO: &str = "065820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1064d1cc17c43eddd222d8c6e250f9e22";

/// The requests up to the token: `getInfo`, the tries, key agreement, then the token with the
/// permission whose `CBOR` is given.
fn authorized(permission: &str) -> Vec<Vec<u8>> {
    vec![
        vec![4],
        hex("06a10201"),
        hex("06a201020202"),
        request("06a501020209", &format!("{HASH_TWO}09{permission}")),
    ]
}

/// The replies up to the token, under protocol two.
fn replies(info: Vec<u8>, more: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut all = vec![info, retries(8), key_agreement(), token(TOKEN_TWO)];
    all.extend(more);
    all
}

fn success() -> Vec<u8> {
    vec![0]
}

fn lines_read(fake: &Fake) -> usize {
    fake.log
        .borrow()
        .iter()
        .filter(|event| **event == Event::Line)
        .count()
}

const PIN_SET: (&str, bool) = ("clientPin", true);
const TOKENS: (&str, bool) = ("pinUvAuthToken", true);

// --- verify-pin ---

#[test]
fn verify_pin_sends_the_pin_once_with_get_pin_token() {
    let info = get_info(&[PIN_SET], &[2], vec![]);
    let mut fake = fido(&["2468"], replies(info, vec![]), &[0xa1]);
    let text = go("fido access verify-pin --device d", &mut fake).unwrap();
    assert_eq!(text, "the FIDO PIN is right");
    let mut expected = authorized("");
    // `getPinToken` names no permission.
    expected[3] = request("06a401020205", HASH_TWO);
    assert_eq!(requests(&fake), expected);
    assert!(fake.said.contains(&"FIDO PIN tries left: 8".to_owned()));

    let info = get_info(&[PIN_SET], &[2], vec![]);
    let all = vec![info, retries(8), key_agreement(), vec![0x31], retries(7)];
    let mut fake = fido(&["2468"], all, &[0xa1]);
    let error = go("fido access verify-pin --device d", &mut fake).unwrap_err();
    assert!(error.contains("wrong PIN"), "{error}");
    assert!(error.ends_with("Tries left: 7"), "{error}");
    assert_eq!(requests(&fake).len(), 5);
    assert_eq!(requests(&fake)[4], hex("06a10201"));
}

#[test]
fn verify_pin_asks_for_nothing_when_there_is_nothing_to_verify() {
    for (info, words) in [
        (
            get_info(&[("clientPin", false)], &[2], vec![]),
            "none is set",
        ),
        (
            get_info(&[PIN_SET], &[2], vec![(0x0c, Value::Bool(true))]),
            "changed first",
        ),
    ] {
        let mut fake = fido(&["2468"], vec![info], &[]);
        let error = go("fido access verify-pin --device d", &mut fake).unwrap_err();
        assert!(error.contains(words), "{error}");
        assert_eq!(requests(&fake), [vec![4]]);
        assert_eq!(lines_read(&fake), 0);
    }
}

// --- authenticatorConfig ---

/// What a key that takes every setting says of itself, with `extra` options and members.
fn configurable(extra: &[(&str, bool)], more: Vec<(u64, Value<'_>)>) -> Vec<u8> {
    let mut options = vec![
        PIN_SET,
        TOKENS,
        ("authnrCfg", true),
        ("setMinPINLength", true),
    ];
    options.extend(extra);
    get_info(&options, &[2], more)
}

fn extension() -> (u64, Value<'static>) {
    (2, Value::Array(vec![Value::Text("minPinLength")]))
}

struct Setting {
    command: &'static str,
    word: &'static str,
    before: Vec<u8>,
    after: Vec<u8>,
    /// The request after `0d`: the map without the proof, then the proof.
    sent: String,
    said: &'static str,
    warned: &'static str,
}

fn settings() -> Vec<Setting> {
    let length = |n| (0x0d, Value::Unsigned(n));
    let rp_max = || (0x10, Value::Unsigned(2));
    vec![
        Setting {
            command: "fido config enable-ep-attestation --device d",
            word: "ENABLE-ENTERPRISE-ATTESTATION",
            before: configurable(&[("ep", false)], vec![]),
            after: configurable(&[("ep", true)], vec![]),
            sent:
                "0da301010302045820ab54ce4015560f7c16261b103154c8bcb777e64df681102d0c344f91bb76ef96"
                    .to_owned(),
            said: "enterprise attestation is enabled",
            warned: "CANNOT be turned off",
        },
        Setting {
            command: "fido config toggle-always-uv --device d",
            word: "TOGGLE-ALWAYS-UV",
            before: configurable(&[("alwaysUv", false)], vec![]),
            after: configurable(&[("alwaysUv", true)], vec![]),
            sent:
                "0da3010203020458201e7eae320b27bc2120f2262d2168dae088d1d5a048b39d0e61c776cc4faaa7be"
                    .to_owned(),
            said: "always-require-user-verification is on",
            warned: "turns ON",
        },
        Setting {
            command: "fido access force-change --device d",
            word: "FORCE-PIN-CHANGE",
            before: configurable(&[], vec![]),
            after: configurable(&[], vec![(0x0c, Value::Bool(true))]),
            sent:
                "0da4010302a103f5030204582078bbe54dafb488bbe26d29470e77bf364a9d684526f92315df356de5\
                   7c28dfb5"
                    .to_owned(),
            said: "the PIN must now be changed (`fido access change-pin`)",
            warned: "locked out",
        },
        Setting {
            command: "fido access set-min-length 8 --device d",
            word: "SET-MIN-PIN-LENGTH",
            before: configurable(&[], vec![length(4)]),
            after: configurable(&[], vec![length(8)]),
            sent: "0da4010302a10108030204582\
                   04f6336da6be376712302e26d38e9e2e064df728a2e74789299ada6ed7da0013e"
                .to_owned(),
            said: "the minimum PIN length is 8",
            warned: "only ever be raised",
        },
        Setting {
            command: "fido access set-min-length 8 --rp-id example.test --device d",
            word: "SET-MIN-PIN-LENGTH",
            before: configurable(&[], vec![length(4), extension(), rp_max()]),
            after: configurable(&[], vec![length(8), (0x0c, Value::Bool(true))]),
            sent: format!(
                "0da4010302a2010802816c{}030204582014041c056e12f5aeda3429e8169d58807f43f5c9e65aee3f\
                 dfd89b2215dd692d",
                "6578616d706c652e74657374"
            ),
            said: "the minimum PIN length is 8; the PIN must now be changed (`fido access \
                   change-pin`)",
            warned: "example.test",
        },
    ]
}

#[test]
fn each_setting_is_one_authenticated_subcommand_between_two_reads() {
    for case in settings() {
        let after = case.after.clone();
        let all = replies(case.before, vec![success(), after]);
        let mut fake = fido(&[case.word, "2468"], all, &[0xa1]);
        let text = go(case.command, &mut fake).unwrap();
        assert_eq!(text, case.said, "{}", case.command);
        let mut expected = authorized("1820");
        expected.push(hex(&case.sent));
        expected.push(vec![4]);
        assert_eq!(requests(&fake), expected, "{}", case.command);
        assert!(
            fake.said.iter().any(|l| l.contains(case.warned)),
            "{:?}",
            fake.said
        );
    }
}

#[test]
fn a_setting_without_its_word_asks_for_no_pin() {
    for case in settings() {
        let mut fake = fido(&["yes", "2468"], vec![case.before], &[]);
        let error = go(case.command, &mut fake).unwrap_err();
        assert_eq!(error, "not confirmed; nothing was sent");
        assert_eq!(requests(&fake), [vec![4]], "{}", case.command);
        assert_eq!(lines_read(&fake), 1);
    }
}

#[test]
fn a_setting_the_key_does_not_report_or_refuses_is_not_sent_again() {
    for case in settings() {
        // The read after the write shows the old state.
        let before = case.before.clone();
        let all = replies(case.before.clone(), vec![success(), before]);
        let mut fake = fido(&[case.word, "2468"], all, &[0xa1]);
        let error = go(case.command, &mut fake).unwrap_err();
        assert!(error.contains("does not report it"), "{error}");
        assert_eq!(requests(&fake).len(), 6);

        let all = replies(case.before, vec![vec![0x37]]);
        let mut fake = fido(&[case.word, "2468"], all, &[0xa1]);
        let error = go(case.command, &mut fake).unwrap_err();
        assert!(error.contains("0x37"), "{error}");
        assert_eq!(requests(&fake).len(), 5);
    }
}

#[test]
fn protocol_one_proves_a_setting_with_sixteen_bytes() {
    let options = |ep| {
        get_info(
            &[PIN_SET, TOKENS, ("authnrCfg", true), ("ep", ep)],
            &[1],
            vec![],
        )
    };
    let all = vec![
        options(false),
        retries(8),
        key_agreement(),
        token(TOKEN_ONE),
        success(),
        options(true),
    ];
    let mut fake = fido(&["ENABLE-ENTERPRISE-ATTESTATION", "2468"], all, &[]);
    go("fido config enable-ep-attestation --device d", &mut fake).unwrap();
    assert_eq!(
        requests(&fake)[4],
        hex("0da3010103010450ab54ce4015560f7c16261b103154c8bc")
    );
}

#[test]
fn a_setting_that_cannot_or_would_not_change_is_refused_before_anything_is_asked() {
    let length = |n| (0x0d, Value::Unsigned(n));
    let without = get_info(&[PIN_SET, TOKENS], &[2], vec![]);
    let listed = configurable(
        &[("ep", false)],
        vec![(0x1f, Value::Array(vec![Value::Unsigned(3)]))],
    );
    let unset = get_info(
        &[
            ("clientPin", false),
            TOKENS,
            ("authnrCfg", true),
            ("ep", false),
        ],
        &[2],
        vec![],
    );
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("config enable-ep-attestation", without, "does not support"),
        ("config enable-ep-attestation", listed, "does not support"),
        ("config enable-ep-attestation", unset, "none is set"),
        (
            "config enable-ep-attestation",
            configurable(&[("ep", true)], vec![]),
            "already enabled",
        ),
        (
            "config enable-ep-attestation",
            configurable(&[], vec![]),
            "does not support",
        ),
        (
            "config toggle-always-uv",
            configurable(&[], vec![]),
            "does not support",
        ),
        (
            "access set-min-length 5",
            configurable(&[], vec![length(6)]),
            "only be raised",
        ),
        (
            "access set-min-length 64",
            configurable(&[], vec![length(6)]),
            "only be raised",
        ),
        (
            "access set-min-length 6",
            configurable(&[], vec![length(6)]),
            "already 6",
        ),
        (
            "access set-min-length 8 --rp-id a.test",
            configurable(&[], vec![]),
            "takes no RP ID",
        ),
        (
            "access set-min-length 8 --rp-id a.test --rp-id b.test",
            configurable(&[], vec![extension(), (0x10, Value::Unsigned(1))]),
            "at most 1",
        ),
    ];
    for (command, info, words) in cases {
        let mut fake = fido(&["2468"], vec![info], &[]);
        let error = go(&format!("fido {command} --device d"), &mut fake).unwrap_err();
        assert!(error.contains(words), "{command}: {error}");
        assert_eq!(requests(&fake), [vec![4]], "{command}");
        assert_eq!(lines_read(&fake), 0, "{command}");
    }
}

#[test]
fn a_command_line_that_is_not_one_of_these_opens_nothing() {
    for command in [
        "fido access set-min-length --device d",
        "fido access set-min-length six --device d",
        "fido access set-min-length 8 --rp-id --device d",
        "fido access set-min-length 8 extra --device d",
        "fido fingerprints --device d",
        "fido fingerprints add --device d",
        "fido fingerprints delete zz --device d",
        "fido credentials delete 123 --device d",
        "fido credentials delete --device d",
        "config reset",
        "oath accounts code a b --reader R",
        "oath accounts code --all --reader R",
    ] {
        let mut fake = fido(&["2468"], vec![], &[]);
        go(command, &mut fake).unwrap_err();
        assert!(!fake.opened(), "{command}");
    }
}

// --- credentials delete ---

fn managed() -> Vec<u8> {
    get_info(&[PIN_SET, TOKENS, ("credMgmt", true)], &[2], vec![])
}

fn two_credentials() -> Vec<Vec<u8>> {
    vec![
        party("example.test", &hex(PARTY), Some(1)),
        entry("ann", 0x10, Some(2)),
        entry("bob", 0x20, None),
    ]
}

#[test]
fn a_credential_is_shown_then_deleted_by_its_whole_id() {
    let mut more = two_credentials();
    more.push(success());
    let mut fake = fido(
        &["2468", "DELETE-CREDENTIAL"],
        replies(managed(), more),
        &[0xa1],
    );
    let text = go("fido credentials delete 212121 --device d", &mut fake).unwrap();
    assert_eq!(text, "the credential is deleted");
    let sent = requests(&fake);
    assert_eq!(sent.len(), 8);
    assert_eq!(sent[..4], authorized("04"));
    // `deleteCredential`: the descriptor `{id, type}` and the proof over `06` and the parameters.
    let start = "0aa4010602a102a26269644321212164747970656a7075626c69632d6b6579030204 5820";
    assert_eq!(
        sent[7],
        hex(&format!("{start}{DELETE_PROOF}").replace(' ', ""))
    );
    assert!(fake.said.iter().any(|l| l.contains("user: bob")));
}

/// Over `06` and `{2: {"id": h'212121', "type": "public-key"}}`.
const DELETE_PROOF: &str = "c0ade320bd3c3e7223e1ed27b89081c59b5084f0f45b028b47b7148d4ac10b7f";

#[test]
fn nothing_is_deleted_without_the_word_a_match_or_the_command() {
    let delete = "fido credentials delete 212121 --device d";
    let mut fake = fido(
        &["2468", "no"],
        replies(managed(), two_credentials()),
        &[0xa1],
    );
    let error = go(delete, &mut fake).unwrap_err();
    assert_eq!(error, "not confirmed; nothing was sent");
    assert_eq!(requests(&fake).len(), 7);

    // A part of an id is not an id.
    for id in ["2121", "999999"] {
        let mut fake = fido(&["2468"], replies(managed(), two_credentials()), &[0xa1]);
        let command = format!("fido credentials delete {id} --device d");
        let error = go(&command, &mut fake).unwrap_err();
        assert!(error.contains("nothing was deleted"), "{error}");
        assert_eq!(requests(&fake).len(), 7);
        assert_eq!(lines_read(&fake), 1);
    }

    let preview = get_info(&[PIN_SET, ("credentialMgmtPreview", true)], &[2], vec![]);
    let mut fake = fido(&["2468"], vec![preview], &[]);
    let error = go(delete, &mut fake).unwrap_err();
    assert!(error.contains("does not delete"), "{error}");
    assert_eq!(requests(&fake), [vec![4]]);
}

// --- fingerprints ---

fn bio(enrolled: bool) -> Vec<u8> {
    get_info(&[PIN_SET, TOKENS, ("bioEnroll", enrolled)], &[2], vec![])
}

fn templates() -> Vec<u8> {
    let template = |id: &'static [u8], name| {
        Value::Map(vec![
            (Value::Unsigned(1), Value::Bytes(id)),
            (Value::Unsigned(2), Value::Text(name)),
        ])
    };
    ok(&Value::Map(vec![(
        Value::Unsigned(7),
        Value::Array(vec![
            template(&[0xab, 0xcd], "right"),
            template(&[0x01], "a\u{1b}"),
        ]),
    )]))
}

/// A `BioEnrollment` request: the map's head and members, then protocol two and the proof.
fn enrollment(start: &str, proof: &str) -> Vec<u8> {
    hex(&format!("09{start}0402055820{proof}"))
}

const ENUMERATE_PROOF: &str = "11fb87e2ba25799862396786838eae47d7403330ee1d4270942553d7a4760cb2";

fn enumerate() -> Vec<u8> {
    enrollment("a401010204", ENUMERATE_PROOF)
}

#[test]
fn fingerprints_are_listed_renamed_and_deleted() {
    let mut fake = fido(&["2468"], replies(bio(true), vec![templates()]), &[0xa1]);
    let text = go("fido fingerprints list --device d", &mut fake).unwrap();
    assert_eq!(text, "abcd  right\n01  a\\u{1b}");
    let sent = requests(&fake);
    assert_eq!(sent[..4], authorized("08"));
    assert_eq!(sent[4], enumerate());

    let sensor = ok(&Value::Map(vec![(Value::Unsigned(8), Value::Unsigned(8))]));
    let all = vec![
        bio(true),
        sensor.clone(),
        retries(8),
        key_agreement(),
        token(TOKEN_TWO),
        templates(),
        success(),
    ];
    let mut fake = fido(&["2468", "RENAME-FINGERPRINT"], all, &[0xa1]);
    go("fido fingerprints rename abcd left --device d", &mut fake).unwrap();
    let sent = requests(&fake);
    assert_eq!(sent[1], hex("09a201010207"));
    assert_eq!(
        sent[6],
        enrollment(
            "a50101020503a20142abcd02646c656674",
            "58287f045e027e4cad372b4dbc8ec85edee8fef10e9b642a51270dbd917fb2da"
        )
    );

    let all = replies(bio(true), vec![templates(), success()]);
    let mut fake = fido(&["2468", "DELETE-FINGERPRINT"], all, &[0xa1]);
    go("fido fingerprints delete ABCD --device d", &mut fake).unwrap();
    assert_eq!(
        requests(&fake)[5],
        enrollment(
            "a50101020603a10142abcd",
            "b7364e0cf40f022ca9409795bc44b7ab1c40be258a7e1d7097f4235bfc382ca1"
        )
    );

    // Without the word, and for an id the key does not have, nothing is written.
    for (command, typed) in [("delete abcd", "no"), ("delete ab", "DELETE-FINGERPRINT")] {
        let all = replies(bio(true), vec![templates()]);
        let mut fake = fido(&["2468", typed], all, &[0xa1]);
        go(
            &format!("fido fingerprints {command} --device d"),
            &mut fake,
        )
        .unwrap_err();
        assert_eq!(requests(&fake).len(), 5, "{command}");
    }
}

fn progress(status: u64, left: u64, id: bool) -> Vec<u8> {
    let mut members = vec![
        (Value::Unsigned(5), Value::Unsigned(status)),
        (Value::Unsigned(6), Value::Unsigned(left)),
    ];
    if id {
        members.push((Value::Unsigned(4), Value::Bytes(&[0xab, 0xcd])));
    }
    ok(&Value::Map(members))
}

fn adding(more: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut all = vec![
        bio(false),
        ok(&Value::Map(vec![])),
        retries(8),
        key_agreement(),
        token(TOKEN_TWO),
    ];
    all.extend(more);
    all
}

const BEGIN_PROOF: &str = "5167c2c2e455871146a79e6b7269df96983c58ea08c45ba2e10232658188172b";
const NEXT_PROOF: &str = "b1ca0cb377d056b172345782c4ffb3a61a1cdd8ee74a8313c463edeb118f9ef7";

#[test]
fn a_fingerprint_is_enrolled_touch_by_touch_then_named() {
    let all = adding(vec![
        progress(0, 2, true),
        progress(7, 2, false),
        progress(0, 1, false),
        progress(0, 0, false),
        success(),
    ]);
    let mut fake = fido(&["2468"], all, &[0xa1]);
    let text = go("fido fingerprints add left --device d", &mut fake).unwrap();
    assert_eq!(text, "enrolled the fingerprint abcd");
    let sent = requests(&fake);
    assert_eq!(sent.len(), 10);
    assert_eq!(sent[5], enrollment("a401010201", BEGIN_PROOF));
    let next = enrollment("a50101020203a10142abcd", NEXT_PROOF);
    assert_eq!(sent[6..9], [next.clone(), next.clone(), next]);
    assert_eq!(
        sent[9],
        enrollment(
            "a50101020503a20142abcd02646c656674",
            "58287f045e027e4cad372b4dbc8ec85edee8fef10e9b642a51270dbd917fb2da"
        )
    );
    assert!(fake.said.iter().any(|l| l.contains("poor quality")));
}

#[test]
fn a_failed_touch_cancels_the_enrollment() {
    let all = adding(vec![progress(0, 2, true), vec![0x2f], success()]);
    let mut fake = fido(&["2468"], all, &[0xa1]);
    let error = go("fido fingerprints add left --device d", &mut fake).unwrap_err();
    assert!(error.ends_with("No fingerprint was added"), "{error}");
    let sent = requests(&fake);
    assert_eq!(sent.len(), 8);
    assert_eq!(sent[7], hex("09a201010203"));
}

#[test]
fn fingerprints_are_refused_before_a_pin_where_they_cannot_work() {
    let preview = get_info(
        &[PIN_SET, ("userVerificationMgmtPreview", true)],
        &[2],
        vec![],
    );
    let none = get_info(&[PIN_SET, TOKENS], &[2], vec![]);
    for (info, command, words) in [
        (none, "list", "takes no fingerprints"),
        (preview, "list", "FIDO_2_1_PRE"),
        (bio(false), "list", "no fingerprint is enrolled"),
        (bio(false), "delete ab", "no fingerprint is enrolled"),
    ] {
        let mut fake = fido(&["2468"], vec![info], &[]);
        let command = format!("fido fingerprints {command} --device d");
        let error = go(&command, &mut fake).unwrap_err();
        assert!(error.contains(words), "{command}: {error}");
        assert_eq!(requests(&fake), [vec![4]]);
        assert_eq!(lines_read(&fake), 0);
    }
    // A name longer than the sensor takes.
    let sensor = ok(&Value::Map(vec![(Value::Unsigned(8), Value::Unsigned(3))]));
    let mut fake = fido(&["2468"], vec![bio(false), sensor], &[]);
    let error = go("fido fingerprints add left --device d", &mut fake).unwrap_err();
    assert!(error.contains("at most 3 bytes"), "{error}");
    assert_eq!(requests(&fake).len(), 2);
    assert_eq!(lines_read(&fake), 0);
}

// --- config reset ---

const SELECT_MANAGEMENT: &[u8] = &[0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17];

const SELECT_OTP: &[u8] = &[0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x20, 0x01, 0x01];
const READ_INFO: &[u8] = &[0, 0x01, 0x13, 0];

/// A device-information answer with its status word: the form factor and the supported `USB`
/// applications, each left out when empty. `PIV` is never enabled, which must not matter.
fn model(form: &[u8], supported: &[u8]) -> Vec<u8> {
    let mut entries = Vec::new();
    for (tag, value) in [(0x04, form), (0x01, supported), (0x03, &[0x02, 0x02][..])] {
        if !value.is_empty() {
            entries.extend([tag, u8::try_from(value.len()).unwrap()]);
            entries.extend(value);
        }
    }
    let mut data = vec![u8::try_from(entries.len()).unwrap()];
    data.extend(entries);
    data.extend(OK);
    data
}

/// A Bio key that supports `U2F`, `PIV` and `FIDO2`.
fn bio_multi_protocol() -> Vec<u8> {
    model(&[0x06], &[0x02, 0x12])
}

#[test]
fn config_reset_reads_the_model_then_selects_and_resets() {
    for form in [0x06, 0x07] {
        let info = model(&[form], &[0x02, 0x12]);
        let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[OK, &info, OK, OK]);
        let text = go("config reset --reader R", &mut fake).unwrap();
        assert_eq!(text, "the key is reset");
        assert_eq!(
            fake.sent(),
            [SELECT_OTP, READ_INFO, SELECT_MANAGEMENT, &[0, 0x1f, 0, 0]]
        );
        assert!(fake.asked_before_opening());
        assert!(fake.said.iter().any(|l| l.contains("ERASES EVERYTHING")));
    }
}

#[test]
fn config_reset_without_its_word_opens_nothing() {
    for typed in ["", "erase-yubikey", "ERASE-FIDO"] {
        let info = bio_multi_protocol();
        let mut fake = Fake::new(&[typed], &[OK, &info, OK, OK]);
        go("config reset --reader R", &mut fake).unwrap_err();
        assert!(!fake.opened(), "{typed}");
    }
}

#[test]
fn config_reset_sends_no_reset_to_a_key_not_identified_as_bio_multi_protocol() {
    let both: &[u8] = &[0x02, 0x12];
    for (form, supported) in [
        // Other bodies, the undefined byte, one no table lists, none at all, two bytes.
        (&[0x00][..], both),
        (&[0x01], both),
        (&[0x05], both),
        (&[0x08], both),
        (&[0x46], both),
        (&[0x86], both),
        (&[], both),
        // A Bio body without PIV, without FIDO2, without the field, or in one byte.
        (&[0x06], &[0x02, 0x02]),
        (&[0x07], &[0x00, 0x12]),
        (&[0x06], &[]),
        (&[0x06], &[0x12]),
        // The bytes the other way round.
        (&[0x06], &[0x12, 0x02]),
    ] {
        let info = model(form, supported);
        let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[OK, &info, OK, OK]);
        let error = go("config reset --reader R", &mut fake).unwrap_err();
        assert!(
            error.contains("does not identify itself") && error.contains("reset was not sent"),
            "{form:02x?} {supported:02x?}: {error}"
        );
        assert_eq!(fake.sent(), [SELECT_OTP, READ_INFO], "{form:02x?}");
    }
}

#[test]
fn config_reset_sends_no_reset_when_the_model_cannot_be_read() {
    let good = bio_multi_protocol();
    // The same answer with a status word that is not success.
    let mut warned = good.clone();
    let at = warned.len() - 2;
    warned[at..].copy_from_slice(&[0x63, 0x00]);
    // A total length that does not match.
    let mut wrong = good.clone();
    wrong[0] += 1;
    // The form factor twice: a Nano, then a Bio.
    let twice: &[u8] = &[10, 4, 1, 2, 4, 1, 6, 1, 2, 2, 0x12, 0x90, 0x00];
    for reply in [
        &warned[..],
        &wrong,
        twice,
        &[0x6d, 0x00],
        &[0x90, 0x00],
        &[0x90],
    ] {
        let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[OK, reply, OK, OK]);
        let error = go("config reset --reader R", &mut fake).unwrap_err();
        assert!(
            error.contains("reset was not sent"),
            "{reply:02x?}: {error}"
        );
        assert_eq!(fake.sent(), [SELECT_OTP, READ_INFO], "{reply:02x?}");
    }

    let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[&[0x6a, 0x82], &good, OK, OK]);
    let error = go("config reset --reader R", &mut fake).unwrap_err();
    assert!(error.contains("reset was not sent"), "{error}");
    assert_eq!(fake.sent(), [SELECT_OTP]);
}

#[test]
fn config_reset_reports_a_refused_select_or_reset() {
    let info = bio_multi_protocol();
    let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[OK, &info, &[0x6a, 0x82], OK]);
    go("config reset --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [SELECT_OTP, READ_INFO, SELECT_MANAGEMENT]);

    let mut fake = Fake::new(&["ERASE-YUBIKEY"], &[OK, &info, OK, &[0x6f, 0x00]]);
    let error = go("config reset --reader R", &mut fake).unwrap_err();
    assert!(error.ends_with("6F00"), "{error}");
}

// --- oath accounts code ---

/// `CALCULATE ALL`'s answer: a `HOTP` account, a touch account and two `TOTP` ones.
fn all_accounts() -> Vec<u8> {
    let mut data = Vec::new();
    for (name, tag, rest) in [
        ("hot", 0x77, &[6][..]),
        ("tap", 0x7c, &[6]),
        ("Mail:ann", 0x76, &[6, 0, 0, 0x30, 0x39]),
        ("mail:bob", 0x76, &[6, 0, 0, 0, 7]),
    ] {
        data.extend([0x71, u8::try_from(name.len()).unwrap()]);
        data.extend(name.as_bytes());
        data.extend([tag, u8::try_from(rest.len()).unwrap()]);
        data.extend(rest);
    }
    data.extend(OK);
    data
}

fn calculate_all() -> Vec<u8> {
    with_data(&[0, 0xa4, 0, 1], &[&[0x74, 8], &(NOW / 30).to_be_bytes()])
}

fn calculate(name: &str, challenge: &[u8]) -> Vec<u8> {
    let length = |n: usize| u8::try_from(n).unwrap();
    with_data(
        &[0, 0xa2, 0, 1],
        &[
            &[0x71, length(name.len())],
            name.as_bytes(),
            &[0x74, length(challenge.len())],
            challenge,
        ],
    )
}

const UNLOCKED: &[u8] = &[0x79, 3, 5, 7, 4, 0x71, 1, 7, 0x90, 0x00];
const CODE: &[u8] = &[0x76, 5, 6, 0, 0, 0x30, 0x39, 0x90, 0x00];

#[test]
fn a_hotp_or_touch_account_named_in_full_is_calculated_once() {
    let time = (NOW / 30).to_be_bytes();
    for (name, challenge, counted) in [("hot", &[][..], true), ("tap", &time[..], false)] {
        for (flag, said) in [
            ("", format!("{name}  012345")),
            (" --single", "012345".to_owned()),
        ] {
            let all = all_accounts();
            let mut fake = Fake::new(&[], &[UNLOCKED, &all, CODE]);
            let command = format!("oath accounts code {name}{flag} --reader R");
            let text = go(&command, &mut fake).unwrap();
            assert_eq!(text, said);
            assert_eq!(
                fake.sent(),
                [OATH_SELECT, &calculate_all(), &calculate(name, challenge)]
            );
            assert!(fake.said.iter().any(|l| l.contains("counter moves on")));
            assert_eq!(
                fake.said.iter().any(|l| l.contains("has moved on")),
                counted
            );
        }
    }
}

#[test]
fn a_part_of_a_name_calculates_no_hotp_and_no_touch_account() {
    let all = all_accounts();
    let mut fake = Fake::new(&[], &[UNLOCKED, &all]);
    let text = go("oath accounts code MAIL --reader R", &mut fake).unwrap();
    assert_eq!(text, "Mail:ann  012345\nmail:bob  000007");
    assert_eq!(fake.sent(), [OATH_SELECT, &calculate_all()]);

    for (query, line) in [
        ("ho", "hot  HOTP, not calculated"),
        ("TAP", "tap  needs a touch, not calculated"),
    ] {
        let mut fake = Fake::new(&[], &[UNLOCKED, &all, CODE]);
        let text = go(&format!("oath accounts code {query} --reader R"), &mut fake).unwrap();
        assert_eq!(text, line);
        assert_eq!(fake.sent().len(), 2, "{query}");
    }
}

#[test]
fn single_takes_exactly_one_account() {
    let all = all_accounts();
    for (query, words) in [
        ("--single", "4 match"),
        ("mail --single", "2 match"),
        ("nobody", "no OATH account matches"),
        ("ho --single", "give its whole name"),
        ("ta --single", "give its whole name"),
    ] {
        let mut fake = Fake::new(&[], &[UNLOCKED, &all, CODE]);
        let command = format!("oath accounts code {query} --reader R");
        let error = go(&command, &mut fake).unwrap_err();
        assert!(error.contains(words), "{query}: {error}");
        assert_eq!(fake.sent().len(), 2, "{query}");
    }
    let mut fake = Fake::new(&[], &[UNLOCKED, &all]);
    let text = go("oath accounts code --single bob --reader R", &mut fake).unwrap();
    assert_eq!(text, "000007");
}

#[test]
fn a_protected_application_is_unlocked_before_a_named_account() {
    let locked = selected(true, None);
    let all = all_accounts();
    let mut fake = Fake::new(
        &["sesame-old"],
        &[&locked, &locked, &proved(PROOF_SHA1), &all, CODE],
    );
    fake.random = [vec![0x11; 8]].into();
    let text = go("oath accounts code hot --reader R", &mut fake).unwrap();
    assert_eq!(text, "hot  012345");
    assert_eq!(fake.sent()[4], calculate("hot", &[]));
}

#[test]
fn an_rp_id_is_not_taken_from_the_next_flag() {
    use crate::fido::config::Change;
    assert!(Change::min_length(&["8", "--rp-id", "example.com"]).is_some());
    assert!(Change::min_length(&["8", "--rp-id", "--rp-id"]).is_none());
}
