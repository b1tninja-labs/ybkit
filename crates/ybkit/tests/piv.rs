//! Yubico's `PIV` commands and answers. All key bytes are invented.

mod common;

use common::{certificate, der, extension};
use ybkit::Error;
use ybkit::management::{FormFactor, Line};
use ybkit::piv::attestation::{self, AttestationExtension};
use ybkit::piv::auth::{self, ManagementKeyAlgorithm};
use ybkit::piv::command::{self, Command, PrivateKey};
use ybkit::piv::response::{self, Metadata, PublicKey, Retries};
use ybkit::piv::{
    KeyAlgorithm, ManagementKeyTouch, Origin, PinPolicy, TouchPolicy, is_attestable_slot,
};

fn header(command: &Command) -> [u8; 4] {
    assert_eq!(command.cla, 0x00);
    [command.cla, command.ins, command.p1, command.p2]
}

#[test]
fn headers_without_data() {
    for (command, expected) in [
        (command::get_version(), [0x00, 0xfd, 0x00, 0x00]),
        (command::reset(), [0x00, 0xfb, 0x00, 0x00]),
        (command::set_pin_retries(5, 7), [0x00, 0xfa, 5, 7]),
        (command::attest(0x9a), [0x00, 0xf9, 0x9a, 0x00]),
        (command::get_serial(), [0x00, 0xf8, 0x00, 0x00]),
        (command::get_metadata(0x81), [0x00, 0xf7, 0x00, 0x81]),
        (command::delete_key(0x9c), [0x00, 0xf6, 0xff, 0x9c]),
    ] {
        assert_eq!(header(&command), expected);
        assert_eq!(command.data, [] as [u8; 0]);
    }
}

#[test]
fn a_move_names_destination_then_source_and_cannot_become_a_delete() {
    let moved = command::move_key(0x9a, 0x82).unwrap();
    assert_eq!(header(&moved), [0x00, 0xf6, 0x82, 0x9a]);
    for (from, to) in [(0x9a, 0xff), (0xf9, 0x82), (0x9a, 0xf9), (0x9a, 0x9a)] {
        assert_eq!(command::move_key(from, to), None, "{from:02x} {to:02x}");
    }
}

#[test]
fn set_management_key_data_and_touch() {
    let key = [0x5a; 24];
    let plain = command::set_management_key(&key, ManagementKeyTouch::Never);
    assert_eq!(header(&plain), [0x00, 0xff, 0xff, 0xff]);
    assert_eq!(plain.data[..3], [0x03, 0x9b, 24]);
    assert_eq!(plain.data[3..], key);
    let touch = command::set_management_key(&key, ManagementKeyTouch::Always);
    assert_eq!(header(&touch), [0x00, 0xff, 0xff, 0xfe]);
}

#[test]
fn an_ec_import_carries_its_policies() {
    let import = command::import_key(
        0x9a,
        0x42,
        &PrivateKey::Ec { s: &[1, 2, 3] },
        Some(PinPolicy::Once),
        Some(TouchPolicy::Cached),
    )
    .unwrap();
    assert_eq!(header(&import), [0x00, 0xfe, 0x42, 0x9a]);
    assert_eq!(import.data, [0x06, 3, 1, 2, 3, 0xaa, 1, 2, 0xab, 1, 3]);
}

#[test]
fn an_rsa_import_uses_each_length_form() {
    let (p, q, dp, dq, qinv) = ([1; 127], [2; 128], [3; 255], [4; 256], [5; 1]);
    let key = PrivateKey::Rsa {
        p: &p,
        q: &q,
        dp: &dp,
        dq: &dq,
        qinv: &qinv,
    };
    let data = command::import_key(0x9d, 0x42, &key, None, None)
        .unwrap()
        .data;
    let mut expected = vec![0x01, 127];
    expected.extend(p);
    expected.extend([0x02, 0x81, 128]);
    expected.extend(q);
    expected.extend([0x03, 0x81, 255]);
    expected.extend(dp);
    expected.extend([0x04, 0x82, 1, 0]);
    expected.extend(dq);
    expected.extend([0x05, 1, 5]);
    assert_eq!(data, expected);
}

#[test]
fn an_import_value_too_long_to_encode_is_refused() {
    let s = vec![0; 65536];
    assert_eq!(
        command::import_key(0x9a, 0x42, &PrivateKey::Ec { s: &s }, None, None),
        Err(Error::UnsupportedLength(65536))
    );
}

#[test]
fn debug_never_shows_key_bytes() {
    let import =
        command::import_key(0x9a, 0x42, &PrivateKey::Ec { s: &[0xde; 4] }, None, None).unwrap();
    assert_eq!(format!("{import:?}"), "Command(00 fe 42 9a, 6 bytes)");
    let set = command::set_management_key(&[0xde; 24], ManagementKeyTouch::Never);
    assert_eq!(format!("{set:?}"), "Command(00 ff ff ff, 27 bytes)");
}

#[test]
fn metadata_with_a_long_public_key() {
    let mut data = vec![0x01, 1, 0x0c, 0x02, 2, 0x02, 0x03, 0x03, 1, 0x01];
    data.extend([0x04, 0x82, 0x01, 0x2c]);
    data.extend([0x77; 300]);
    data.extend([0x05, 1, 0x01, 0x06, 2, 9, 4]);
    assert_eq!(
        response::parse_metadata(&data),
        Ok(Metadata {
            algorithm: Some(KeyAlgorithm::Aes256),
            policy: Some((PinPolicy::Once, TouchPolicy::Cached)),
            origin: Some(Origin::Generated),
            public_key: Some(vec![0x77; 300]),
            default_value: Some(true),
            retries: Some(Retries {
                total: 9,
                remaining: 4
            }),
        })
    );
    assert_eq!(response::parse_metadata(&[]), Ok(Metadata::default()));
}

/// The management key and `PIN` examples of `yubico:piv-metadata`.
#[test]
fn metadata_examples_of_the_page() {
    assert_eq!(
        response::parse_metadata(&[1, 1, 0x03, 2, 2, 0, 1, 5, 1, 0]),
        Ok(Metadata {
            algorithm: Some(KeyAlgorithm::TripleDes),
            policy: Some((PinPolicy::Default, TouchPolicy::Never)),
            default_value: Some(false),
            ..Metadata::default()
        })
    );
    assert_eq!(
        response::parse_metadata(&[1, 1, 0xff, 5, 1, 1, 6, 2, 5, 5]),
        Ok(Metadata {
            algorithm: Some(KeyAlgorithm::PinOrPuk),
            default_value: Some(true),
            retries: Some(Retries {
                total: 5,
                remaining: 5
            }),
            ..Metadata::default()
        })
    );
}

#[test]
fn key_algorithm_codes_are_those_of_the_metadata_page() {
    let codes: Vec<u8> = KeyAlgorithm::ALL.iter().map(|a| a.code()).collect();
    assert_eq!(
        codes,
        [
            0xff, 0x03, 0x08, 0x0a, 0x0c, 0x06, 0x07, 0x05, 0x16, 0x11, 0x14
        ]
    );
}

#[test]
fn public_keys_are_an_rsa_pair_or_a_point() {
    let mut rsa = vec![0x81, 0x82, 0x01, 0x00];
    rsa.extend([0xc3; 256]);
    rsa.extend([0x82, 3, 1, 0, 1]);
    assert_eq!(
        response::parse_public_key(&rsa),
        Ok(PublicKey::Rsa {
            modulus: &[0xc3; 256],
            exponent: &[1, 0, 1]
        })
    );
    assert_eq!(
        response::parse_public_key(&[0x86, 2, 4, 9]),
        Ok(PublicKey::Ec { point: &[4, 9] })
    );
    for (data, error) in [
        (&[][..], Error::Truncated),
        (&[0x81, 1, 9], Error::Truncated),
        (&[0x30, 0], Error::UnknownTag(0x30)),
        (
            &[0x81, 1, 9, 0x86, 0],
            Error::UnexpectedTag {
                expected: 0x82,
                found: 0x86,
            },
        ),
        (&[0x86, 1, 4, 0], Error::BadValue(0x04)),
    ] {
        assert_eq!(response::parse_public_key(data), Err(error), "{data:02x?}");
    }
}

#[test]
fn malformed_metadata_is_refused() {
    for (data, error) in [
        (&[0x01][..], Error::Truncated),
        (&[0x01, 2, 0], Error::Truncated),
        (&[0x04, 0x82, 0x01], Error::Truncated),
        (&[0x04, 0x81], Error::Truncated),
        (&[0x04, 0x80], Error::UnsupportedLength(0x80)),
        (&[0x04, 0x83, 0, 0, 1, 0], Error::UnsupportedLength(0x83)),
        (&[0x07, 0], Error::UnknownTag(0x07)),
        (&[0x01, 1, 3, 0x01, 1, 3], Error::DuplicateTag(0x01)),
        (&[0x01, 0], Error::BadValue(0x01)),
        (&[0x01, 1, 0x04], Error::BadValue(0x01)),
        (&[0x02, 1, 1], Error::BadValue(0x02)),
        (&[0x02, 2, 4, 1], Error::BadValue(0x02)),
        (&[0x02, 2, 1, 4], Error::BadValue(0x02)),
        (&[0x03, 1, 0], Error::BadValue(0x03)),
        (&[0x05, 1, 2], Error::BadValue(0x05)),
        (&[0x06, 1, 5], Error::BadValue(0x06)),
    ] {
        assert_eq!(response::parse_metadata(data), Err(error), "{data:02x?}");
    }
}

/// The example of `yubico:piv-version`.
#[test]
fn version_is_three_bytes() {
    assert_eq!(response::parse_version(&[5, 2, 4]), Ok([5, 2, 4]));
    for wrong in [&[5, 2][..], &[5, 2, 4, 0]] {
        assert_eq!(response::parse_version(wrong), Err(Error::BadValue(0xfd)));
    }
}

/// The extension values in the example certificate of `yubico:piv-attest`.
#[test]
fn attestation_values_of_the_example_certificate() {
    assert_eq!(
        attestation::parse_firmware_version(&[0x05, 0x02, 0x04]),
        Ok([5, 2, 4])
    );
    assert_eq!(
        attestation::parse_serial_number(&[0x02, 0x04, 0x00, 0xae, 0x17, 0xfb]),
        Ok(0x00ae_17fb)
    );
    assert_eq!(
        attestation::parse_policy(&[0x03, 0x01]),
        Ok((PinPolicy::Always, TouchPolicy::Never))
    );
    assert_eq!(
        attestation::parse_form_factor(&[0x01]),
        Ok((FormFactor::KeychainUsbA, Line::Standard))
    );
}

#[test]
fn an_attestation_serial_number_is_a_der_integer_of_32_bits() {
    let parse = attestation::parse_serial_number;
    assert_eq!(parse(&[2, 1, 0]), Ok(0));
    assert_eq!(parse(&[2, 5, 0, 0xff, 0xff, 0xff, 0xff]), Ok(u32::MAX));
    for bad in [
        &[][..],
        &[2, 0],
        &[4, 1, 1],
        &[2, 2, 1],
        &[2, 1, 1, 1],
        &[2, 1, 0x80],
        &[2, 2, 0, 1],
        &[2, 5, 1, 0, 0, 0, 0],
    ] {
        assert_eq!(parse(bad), Err(Error::BadValue(7)), "{bad:02x?}");
    }
}

#[test]
fn attestable_slots_are_the_four_and_the_twenty_retired() {
    let listed: Vec<u8> = (0..=0xff).filter(|&s| is_attestable_slot(s)).collect();
    let mut expected: Vec<u8> = (0x82..=0x95).collect();
    expected.extend([0x9a, 0x9c, 0x9d, 0x9e]);
    assert_eq!(listed, expected);
}

/// The headers and first calls of `yubico:piv-auth-mgmt`; the other bytes are invented.
#[test]
fn management_key_authentication_is_framed() {
    let algorithms: Vec<u8> = ManagementKeyAlgorithm::ALL
        .iter()
        .map(|a| a.code())
        .collect();
    assert_eq!(algorithms, [0x03, 0x08, 0x0a, 0x0c]);
    let aes = ManagementKeyAlgorithm::Aes192;

    let single = auth::request_challenge(aes);
    assert_eq!(header(&single), [0x00, 0x87, 0x0a, 0x9b]);
    assert_eq!(single.data, [0x7c, 2, 0x81, 0]);
    let mutual = auth::request_mutual_challenge(ManagementKeyAlgorithm::TripleDes);
    assert_eq!(header(&mutual), [0x00, 0x87, 0x03, 0x9b]);
    assert_eq!(mutual.data, [0x7c, 2, 0x80, 0]);

    let answer = auth::answer_challenge(aes, &[0x11; 8]).unwrap();
    assert_eq!(header(&answer), [0x00, 0x87, 0x0a, 0x9b]);
    let mut expected = vec![0x7c, 0x0a, 0x82, 0x08];
    expected.extend([0x11; 8]);
    assert_eq!(answer.data, expected);

    let answer = auth::answer_mutual_challenge(aes, &[0x11; 8], &[0x22; 8]).unwrap();
    assert_eq!(header(&answer), [0x00, 0x87, 0x0a, 0x9b]);
    let mut expected = vec![0x7c, 0x16, 0x80, 0x08];
    expected.extend([0x11; 8]);
    expected.extend([0x81, 0x08]);
    expected.extend([0x22; 8]);
    expected.extend([0x82, 0x00]);
    assert_eq!((answer.data.len(), &answer.data), (0x18, &expected));
    assert_eq!(auth::AUTHENTICATE_FAILED, 0x6982);
}

#[test]
fn authentication_answers_are_one_value_in_a_template() {
    let framed = |tag| {
        let mut data = vec![0x7c, 0x0a, tag, 0x08];
        data.extend([0x33; 8]);
        data
    };
    let value: &[u8] = &[0x33; 8];
    assert_eq!(auth::parse_challenge(&framed(0x81)), Ok(value));
    assert_eq!(auth::parse_mutual_challenge(&framed(0x80)), Ok(value));
    assert_eq!(auth::parse_yubikey_response(&framed(0x82)), Ok(value));
    assert_eq!(
        auth::parse_challenge(&framed(0x80)),
        Err(Error::UnexpectedTag {
            expected: 0x81,
            found: 0x80
        })
    );
    for (data, error) in [
        (&[][..], Error::Truncated),
        (&[0x7c, 3, 0x81, 1], Error::Truncated),
        (
            &[0x53, 0],
            Error::UnexpectedTag {
                expected: 0x7c,
                found: 0x53,
            },
        ),
        (&[0x7c, 3, 0x81, 1, 9, 0], Error::BadValue(0x7c)),
        (&[0x7c, 4, 0x81, 1, 9, 0], Error::BadValue(0x81)),
        (&[0x7c, 2, 0x81, 0], Error::BadValue(0x81)),
    ] {
        assert_eq!(auth::parse_challenge(data), Err(error), "{data:02x?}");
    }
}

#[test]
fn serial_is_four_bytes_big_endian() {
    // The page's own example.
    assert_eq!(
        response::parse_serial(&[0x00, 0x01, 0xe2, 0x40]),
        Ok(123_456)
    );
    for wrong in [&[0; 3][..], &[0; 5]] {
        assert_eq!(response::parse_serial(wrong), Err(Error::BadValue(0xf8)));
    }
}

#[test]
fn a_cached_touch_for_the_management_key_is_fd() {
    let cached = command::set_management_key(&[0xde; 24], ManagementKeyTouch::Cached);
    assert_eq!((cached.p1, cached.p2), (0xff, 0xfd));
}

#[test]
fn attestation_extensions_sit_under_yubicos_arc() {
    assert_eq!(attestation::ATTESTATION_OID_ARC, "1.3.6.1.4.1.41482.3");
    let arcs: Vec<u8> = AttestationExtension::ALL.iter().map(|e| e.code()).collect();
    assert_eq!(arcs, [3, 7, 8, 9, 10, 11]);
}

#[test]
fn attestation_extension_values_are_read_as_the_page_lists_them() {
    assert_eq!(
        attestation::parse_firmware_version(&[4, 3, 0]),
        Ok([4, 3, 0])
    );
    for bad in [&[4, 3][..], &[4, 3, 0, 0]] {
        assert_eq!(
            attestation::parse_firmware_version(bad),
            Err(Error::BadValue(3))
        );
    }
    assert_eq!(
        attestation::parse_policy(&[1, 3]),
        Ok((PinPolicy::Never, TouchPolicy::Cached))
    );
    for bad in [
        &[][..],
        &[1],
        &[0, 1],
        &[1, 0],
        &[4, 1],
        &[1, 4],
        &[1, 1, 1],
    ] {
        assert_eq!(attestation::parse_policy(bad), Err(Error::BadValue(8)));
    }
    assert_eq!(
        attestation::parse_form_factor(&[0x83]),
        Ok((FormFactor::KeychainUsbC, Line::Fips))
    );
    // 06 and 41 are form factors of the management guide that this page does not list.
    for bad in [&[][..], &[0x00], &[0x06], &[0x41], &[0x01, 0x01]] {
        assert_eq!(attestation::parse_form_factor(bad), Err(Error::BadValue(9)));
    }
}

#[test]
fn an_attestation_extension_is_found_in_a_certificate() {
    use AttestationExtension::{Fips, FirmwareVersion, Policy, SerialNumber};
    let certificate = certificate(&[
        // The same last arc under another of Yubico's arcs, and one arc deeper.
        extension(&[5, 3], false, &[9]),
        extension(&[3, 3, 1], false, &[9]),
        extension(&[3, 3], false, &[5, 2, 4]),
        extension(&[3, 8], true, &[2, 3]),
        extension(&[3, 10], false, &[]),
    ]);
    let find = |wanted| attestation::find_extension(&certificate, wanted);
    assert_eq!(find(FirmwareVersion), Ok(Some(&[5, 2, 4][..])));
    assert_eq!(find(Policy), Ok(Some(&[2, 3][..])));
    assert_eq!(find(Fips), Ok(Some(&[][..])));
    assert_eq!(find(SerialNumber), Ok(None));
}

#[test]
fn a_certificate_without_extensions_has_none() {
    let bare = certificate(&[]);
    let found = attestation::find_extension(&bare, AttestationExtension::FirmwareVersion);
    assert_eq!(found, Ok(None));
}

#[test]
fn a_certificate_that_is_not_as_rfc_5280_gives_it_is_refused() {
    let firmware = AttestationExtension::FirmwareVersion;
    let one = extension(&[3, 3], false, &[5, 2, 4]);
    let good = certificate(std::slice::from_ref(&one));
    let find =
        |data: &[u8]| attestation::find_extension(data, firmware).map(|v| v.map(<[u8]>::len));

    assert_eq!(find(&good), Ok(Some(3)));
    assert_eq!(
        find(&certificate(&[one.clone(), one.clone()])),
        Err(Error::DuplicateTag(3))
    );
    for end in 0..good.len() {
        assert_eq!(find(&good[..end]), Err(Error::Truncated), "{end}");
    }
    let mut trailing = good;
    trailing.push(0);
    assert_eq!(find(&trailing), Err(Error::BadValue(0x30)));
    assert_eq!(
        find(&[0x31, 0]),
        Err(Error::UnexpectedTag {
            expected: 0x30,
            found: 0x31
        })
    );
    // An extension with something after its value.
    let extra = der(0x30, &[&one[2..], &[0x05, 0x00]]);
    assert_eq!(find(&certificate(&[extra])), Err(Error::BadValue(0x04)));
}

#[test]
fn challenge_widths_are_one_cipher_block() {
    let widths: Vec<usize> = ManagementKeyAlgorithm::ALL
        .iter()
        .map(|a| a.challenge_length())
        .collect();
    assert_eq!(widths, [8, 16, 16, 16]);
}

/// The bytes of `nist:sp800-73pt2-5§A.1`, `AES-128`.
#[test]
fn the_aes_authentication_example_of_sp_800_73() {
    let algorithm = ManagementKeyAlgorithm::Aes128;
    let request = auth::request_challenge(algorithm);
    assert_eq!(header(&request), [0x00, 0x87, 0x08, 0x9b]);
    assert_eq!(request.data, [0x7c, 0x02, 0x81, 0x00]);

    let challenge: Vec<u8> = (1..=16).collect();
    let answer = [&[0x7c, 0x12, 0x81, 0x10][..], &challenge].concat();
    assert_eq!(auth::parse_challenge(&answer), Ok(&challenge[..]));
    assert_eq!(challenge.len(), algorithm.challenge_length());

    let response = [
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0x22, 0x11, 0x33,
        0x11,
    ];
    let finish = auth::answer_challenge(algorithm, &response).unwrap();
    assert_eq!(
        finish.data,
        [&[0x7c, 0x12, 0x82, 0x10][..], &response].concat()
    );
}

#[test]
fn the_standard_pin_commands_have_the_shapes_of_sp_800_73() {
    use ybkit::piv::{command, pin_field, puk_field};

    let pin = pin_field(b"111222").unwrap();
    assert_eq!(pin, *b"111222\xff\xff");
    let puk = puk_field(b"33334444").unwrap();
    for (built, ins, p2, first, second) in [
        (command::change_pin(&pin, &puk), 0x24, 0x80, pin, puk),
        (command::change_puk(&puk, &pin), 0x24, 0x81, puk, pin),
        (command::unblock_pin(&puk, &pin), 0x2c, 0x80, puk, pin),
    ] {
        assert_eq!((built.cla, built.ins, built.p1, built.p2), (0, ins, 0, p2));
        assert_eq!(built.data, [first, second].concat());
    }
    let select = command::select();
    assert_eq!((select.ins, select.p1, select.p2), (0xa4, 4, 0));
    assert_eq!(select.data, [0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0]);
}

#[test]
fn a_pin_or_puk_of_the_wrong_length_or_characters_has_no_field() {
    use ybkit::piv::{pin_field, puk_field};

    assert!(pin_field(b"12345678").is_some());
    assert!(pin_field(b"ab c!~").is_some());
    for pin in [
        &b"12345"[..],
        b"123456789",
        b"12345\n",
        b"12345\x7f",
        b"12345\xff",
    ] {
        assert_eq!(pin_field(pin), None, "{pin:?}");
    }
    for puk in [
        &b"1234567"[..],
        b"123456789",
        b"1234567\0",
        b"123456\xc3\xa9",
    ] {
        assert_eq!(puk_field(puk), None, "{puk:?}");
    }
}

/// A buffer that grows as it is filled leaves copies of the key behind, out of a caller's reach.
#[test]
fn the_data_of_a_key_import_is_allocated_once() {
    let half = [0x5a; 64];
    let key = PrivateKey::Rsa {
        p: &half,
        q: &half,
        dp: &half,
        dq: &half,
        qinv: &half,
    };
    let data = command::import_key(0x9a, 0x06, &key, None, None)
        .unwrap()
        .data;
    // Five values of 64 bytes, each with up to four bytes before it, and the two policies.
    assert_eq!(data.capacity(), 5 * (64 + 4) + 2 * 3);
}
