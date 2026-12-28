//! `OATH` framing, and the vectors of `RFC 4226` appendix D and `RFC 6238` appendix B.

use std::num::NonZeroU64;

use ybkit::Error;
use ybkit::oath::Algorithm;
use ybkit::oath::command::{self, Credential, Factor, Form};
use ybkit::oath::response::{self, Code, Outcome};

fn hex<const N: usize>(text: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn rfc_4226_truncation_gives_the_published_codes() {
    let vectors = [
        ("cc93cf18508d94934c64b65d8ba7667fb7cde4b0", "755224"),
        ("75a48a19d4cbe100644e8ac1397eea747a2d33ab", "287082"),
        ("0bacb7fa082fef30782211938bc1c5e70416ff44", "359152"),
        ("66c28227d03a2d5529262ff016a1e6ef76557ece", "969429"),
        ("a904c900a64b35909874b33e61c5938a8e15ed1c", "338314"),
        ("a37e783d7b7233c083d4f62926c7a25f238d0316", "254676"),
        ("bc9cd28561042c83f219324d3c607256c03272ae", "287922"),
        ("a4fb960c0bc06e1eabb804e5b397cdc4b45596fa", "162583"),
        ("1b3c89f65e6c9e883012052823443f048b4332db", "399871"),
        ("1637409809a679dc698207310c8c7fc07290d9e5", "520489"),
    ];
    for (hmac, expected) in vectors {
        let code = Code {
            truncated: true,
            digits: 6,
            bytes: response::truncate_sha1(&hex(hmac)).to_vec(),
        };
        assert_eq!(code.decimal().as_deref(), Some(expected));
    }
}

#[test]
fn rfc_6238_time_steps() {
    let period = NonZeroU64::new(30).unwrap();
    let vectors = [
        (59, "0000000000000001"),
        (1_111_111_109, "00000000023523EC"),
        (1_111_111_111, "00000000023523ED"),
        (1_234_567_890, "000000000273EF07"),
        (2_000_000_000, "0000000003F940AA"),
        (20_000_000_000, "0000000027BC86AA"),
    ];
    for (time, step) in vectors {
        assert_eq!(command::time_step(time, period), hex::<8>(step));
    }
}

#[test]
fn a_code_is_padded_and_bounded() {
    let code = |truncated, digits| Code {
        truncated,
        digits,
        bytes: vec![0x80, 0, 0, 7],
    };
    assert_eq!(code(true, 6).decimal().as_deref(), Some("000007"));
    assert_eq!(code(true, 0).decimal(), None);
    assert_eq!(code(true, 10).decimal(), None);
    assert_eq!(code(false, 6).decimal(), None);
    assert!(!format!("{:?}", code(true, 6)).contains("128"));
}

#[test]
fn headers() {
    let select = command::select();
    assert_eq!(
        (select.cla, select.ins, select.p1, select.p2),
        (0, 0xa4, 4, 0)
    );
    assert_eq!(select.data.len(), 7);
    assert_eq!(command::list().ins, 0xa1);
    assert_eq!(command::send_remaining().ins, 0xa5);
    let all = command::calculate_all(&[1, 2], Form::Truncated).unwrap();
    assert_eq!((all.ins, all.p1, all.p2), (0xa4, 0, 1));
    assert_eq!(all.data, [0x74, 2, 1, 2]);
}

#[test]
fn calculate_frames_name_then_challenge() {
    let command = command::calculate(b"ab", &[9; 8], Form::Full).unwrap();
    assert_eq!((command.ins, command.p2), (0xa2, 0));
    assert_eq!(
        command.data,
        [0x71, 2, b'a', b'b', 0x74, 8, 9, 9, 9, 9, 9, 9, 9, 9]
    );
}

#[test]
fn put_frames_each_entry() {
    let credential = Credential {
        name: b"ab",
        algorithm: Algorithm::HmacSha256,
        factor: Factor::Hotp {
            initial: Some([0, 0, 0, 5]),
        },
        digits: 8,
        key: &[0xee; 3],
        only_increasing: false,
        require_touch: true,
    };
    let command = command::put(&credential).unwrap();
    assert_eq!(command.ins, 0x01);
    assert_eq!(
        command.data,
        [
            0x71, 2, b'a', b'b', 0x73, 5, 0x12, 8, 0xee, 0xee, 0xee, 0x78, 0x02, 0x7a, 4, 0, 0, 0,
            5
        ]
    );
    let shown = format!("{command:?}");
    assert!(
        shown.contains("01 00 00, 19 bytes") && !shown.contains("238"),
        "{shown}"
    );
    let plain = Credential {
        factor: Factor::Totp,
        require_touch: false,
        ..credential
    };
    let data = command::put(&plain).unwrap().data;
    assert_eq!(
        data,
        [0x71, 2, b'a', b'b', 0x73, 5, 0x22, 8, 0xee, 0xee, 0xee]
    );
}

#[test]
fn over_long_values_are_refused() {
    assert_eq!(
        command::calculate(&[b'a'; 65], &[], Form::Full).unwrap_err(),
        Error::NameTooLong(65)
    );
    assert!(command::calculate(&[b'a'; 64], &[], Form::Full).is_ok());
    assert_eq!(
        command::calculate_all(&[0; 128], Form::Full).unwrap_err(),
        Error::UnsupportedLength(128)
    );
}

#[test]
fn select_and_list_answers() {
    let selected =
        response::parse_select(&[0x79, 3, 5, 4, 3, 0x71, 1, 7, 0x74, 1, 8, 0x7b, 1, 1]).unwrap();
    assert_eq!(selected.version, [5, 4, 3]);
    assert_eq!(selected.challenge, Some(vec![8]));
    assert_eq!(selected.algorithm, Some(1));
    let open = response::parse_select(&[0x79, 0, 0x71, 0]).unwrap();
    assert_eq!(open.challenge, None);

    let listed = response::parse_list(&[0x72, 3, 0x21, b'h', b'i', 0x72, 1, 0x12]).unwrap();
    assert_eq!(listed[0].name, b"hi");
    assert_eq!(listed[0].kind(), Some(ybkit::oath::Kind::Totp));
    assert_eq!(listed[1].algorithm(), Some(Algorithm::HmacSha256));
    assert_eq!(response::parse_list(&[0x72, 5, 1]), Err(Error::Truncated));
}

#[test]
fn calculate_answers() {
    let code = response::parse_calculate(&[0x76, 5, 6, 0x4c, 0x93, 0xcf, 0x18]).unwrap();
    assert_eq!(code.decimal().as_deref(), Some("755224"));
    assert!(response::parse_calculate(&[0x77, 1, 6]).is_err());

    let all = response::parse_calculate_all(&[
        0x71, 1, b'a', 0x77, 1, 6, 0x71, 1, b'b', 0x7c, 1, 8, 0x71, 1, b'c', 0x75, 2, 6, 1,
    ])
    .unwrap();
    assert_eq!(all[0].1, Outcome::Hotp { digits: 6 });
    assert_eq!(all[1].1, Outcome::TouchRequired { digits: 8 });
    assert!(matches!(&all[2].1, Outcome::Calculated(c) if !c.truncated && c.bytes == [1]));
    assert!(response::parse_calculate_all(&[0x71, 1, b'a']).is_err());
}

#[test]
fn validate_frames_response_then_challenge() {
    let command = command::validate(&[0xee; 3], &[0xdd; 2]).unwrap();
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0, 0xa3, 0, 0)
    );
    assert_eq!(
        command.data,
        [0x75, 3, 0xee, 0xee, 0xee, 0x74, 2, 0xdd, 0xdd]
    );
    assert_eq!(format!("{command:?}"), "Command(00 a3 00 00, 9 bytes)");
    assert_eq!(
        command::validate(&[0; 128], &[]).unwrap_err(),
        Error::UnsupportedLength(128)
    );
}

#[test]
fn validate_answers() {
    let answer = response::parse_validate(&[0x75, 2, 0xee, 0xee]).unwrap();
    assert_eq!(answer.response, [0xee, 0xee]);
    assert_eq!(format!("{answer:?}"), "Validated(2 bytes)");
    assert_eq!(response::parse_validate(&[]), Err(Error::Truncated));
    assert_eq!(
        response::parse_validate(&[0x75, 2, 1]),
        Err(Error::Truncated)
    );
    assert_eq!(
        response::parse_validate(&[0x75, 0]),
        Err(Error::BadValue(0x75))
    );
    assert_eq!(
        response::parse_validate(&[0x75, 1, 1, 0]),
        Err(Error::BadValue(0x75))
    );
    assert_eq!(
        response::parse_validate(&[0x76, 1, 1]),
        Err(Error::UnexpectedTag {
            expected: 0x75,
            found: 0x76
        })
    );
}

#[test]
fn set_code_frames_key_challenge_and_response() {
    let command =
        command::set_code(Algorithm::HmacSha256, &[0xee; 16], &[0xdd; 8], &[0xcc; 32]).unwrap();
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0, 0x03, 0, 0)
    );
    let mut expected = vec![0x73, 17, 0x02];
    expected.extend([0xee; 16]);
    expected.extend([0x74, 8]);
    expected.extend([0xdd; 8]);
    expected.extend([0x75, 32]);
    expected.extend([0xcc; 32]);
    assert_eq!(command.data, expected);
    assert_eq!(format!("{command:?}"), "Command(00 03 00 00, 63 bytes)");
}

#[test]
fn removing_the_code_sends_an_empty_key() {
    let command = command::remove_code();
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0, 0x03, 0, 0)
    );
    assert_eq!(command.data, [0x73, 0]);
}

#[test]
fn delete_and_reset() {
    let delete = command::delete(b"ab").unwrap();
    assert_eq!(
        (delete.cla, delete.ins, delete.p1, delete.p2),
        (0, 0x02, 0, 0)
    );
    assert_eq!(delete.data, [0x71, 2, b'a', b'b']);
    assert_eq!(
        command::delete(&[b'a'; 65]).unwrap_err(),
        Error::NameTooLong(65)
    );
    let reset = command::reset();
    assert_eq!(
        (reset.cla, reset.ins, reset.p1, reset.p2),
        (0, 0x04, 0xde, 0xad)
    );
    assert_eq!(reset.data.len(), 0);
}

#[test]
fn select_names_what_is_wrong_with_a_tag() {
    let unknown = response::parse_select(&[0x79, 0, 0x71, 0, 0x7f, 0]);
    assert_eq!(unknown, Err(Error::UnknownTag(0x7f)));
    let twice = response::parse_select(&[0x79, 0, 0x71, 0, 0x74, 0, 0x74, 0]);
    assert_eq!(twice, Err(Error::DuplicateTag(0x74)));
}

/// The example command of `yubico:oath-commands§Put credential`. The name and the secret are the
/// sample data that page publishes, not a real account or a real secret.
#[test]
fn put_builds_the_example_command_of_the_manual() {
    let mut key = [0; 14];
    key[0] = 0x9c;
    let command = command::put(&Credential {
        name: b"Microsoft:test@outlook.com",
        algorithm: Algorithm::HmacSha1,
        factor: Factor::Totp,
        digits: 6,
        key: &key,
        only_increasing: false,
        require_touch: true,
    })
    .unwrap();
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0x00, 0x01, 0x00, 0x00)
    );
    assert_eq!(command.data.len(), 0x30);
    let example = concat!(
        "711a4d6963726f736f66743a74657374406f75746c6f6f6b2e636f6d",
        "731021069c00000000000000000000000000",
        "7802"
    );
    assert_eq!(command.data, hex::<48>(example));
}
