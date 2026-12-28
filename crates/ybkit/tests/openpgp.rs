//! The `OpenPGP` commands, byte for byte against the pages. All certificate bytes are invented.

mod common;

use common::{certificate, der, extension};
use ybkit::management::{FormFactor, Line};
use ybkit::openpgp::attestation;
use ybkit::openpgp::{
    self, AttestationExtension, AttestationKeyData, AttestedKey, KeySource, MAX_CERTIFICATE_LENGTH,
    TouchPolicy, TouchTarget, parse_generation_date, parse_touch_policy,
};
use ybkit::{Command, Error};

fn bytes(command: &Command) -> Vec<u8> {
    let mut out = vec![command.cla, command.ins, command.p1, command.p2];
    out.extend_from_slice(&command.data);
    out
}

#[test]
fn select_and_attest() {
    assert_eq!(
        bytes(&openpgp::select()),
        [0x00, 0xa4, 0x04, 0x00, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01]
    );
    for (key, p1) in [
        (AttestedKey::Signature, 1),
        (AttestedKey::Decryption, 2),
        (AttestedKey::Authentication, 3),
    ] {
        assert_eq!(bytes(&openpgp::attest(key)), [0x80, 0xfb, p1, 0x00]);
    }
}

/// The certificate order runs the other way from `P1` of the attestation instruction.
#[test]
fn a_keys_certificate_is_selected_by_its_occurrence() {
    for (key, occurrence) in [
        (AttestedKey::Authentication, 0),
        (AttestedKey::Decryption, 1),
        (AttestedKey::Signature, 2),
    ] {
        assert_eq!(
            bytes(&openpgp::select_certificate(key)),
            [
                0x00, 0xa5, occurrence, 0x04, 0x60, 0x04, 0x5c, 0x02, 0x7f, 0x21
            ]
        );
    }
    assert_eq!(bytes(&openpgp::get_certificate()), [0x00, 0xca, 0x7f, 0x21]);
}

#[test]
fn the_attestation_certificate_is_read_and_replaced() {
    assert_eq!(
        bytes(&openpgp::get_attestation_certificate()),
        [0x00, 0xca, 0x00, 0xfc]
    );
    let put = openpgp::put_attestation_certificate(&[0x30, 0x00]).unwrap();
    assert_eq!(bytes(&put), [0x00, 0xda, 0x00, 0xfc, 0x30, 0x00]);
    let longest = vec![0; MAX_CERTIFICATE_LENGTH];
    assert!(openpgp::put_attestation_certificate(&longest).is_ok());
    for bad in [vec![], vec![0; MAX_CERTIFICATE_LENGTH + 1]] {
        assert_eq!(
            openpgp::put_attestation_certificate(&bad),
            Err(Error::BadValue(0xfc))
        );
    }
}

#[test]
fn touch_policies_are_written_and_read() {
    for (target, tag) in [
        (TouchTarget::Signature, 0xd6),
        (TouchTarget::Decryption, 0xd7),
        (TouchTarget::Authentication, 0xd8),
        (TouchTarget::Attestation, 0xd9),
    ] {
        assert_eq!(
            bytes(&openpgp::get_touch_policy(target)),
            [0x00, 0xca, 0x00, tag]
        );
        let set = openpgp::set_touch_policy(target, TouchPolicy::Cached);
        assert_eq!(bytes(&set), [0x00, 0xda, 0x00, tag, 0x03, 0x20]);
    }
    let target = TouchTarget::Signature;
    assert_eq!(
        parse_touch_policy(target, &[0x02, 0x20]),
        Ok(TouchPolicy::Permanent)
    );
    for bad in [&[][..], &[0x01], &[0x05, 0x20], &[0x01, 0x20, 0x00]] {
        assert_eq!(parse_touch_policy(target, bad), Err(Error::BadValue(0xd6)));
    }
}

#[test]
fn attestation_key_data_is_read_and_written_at_its_width() {
    for (item, tag, width) in [
        (AttestationKeyData::Algorithm, 0xda, 6),
        (AttestationKeyData::Fingerprint, 0xdb, 20),
        (AttestationKeyData::CaFingerprint, 0xdc, 20),
        (AttestationKeyData::GenerationDate, 0xdd, 4),
    ] {
        assert_eq!(
            bytes(&openpgp::get_attestation_key_data(item)),
            [0x00, 0xca, 0x00, tag]
        );
        let value = vec![0x11; width];
        let put = openpgp::put_attestation_key_data(item, &value).unwrap();
        assert_eq!(bytes(&put), [&[0x00, 0xda, 0x00, tag][..], &value].concat());
        assert_eq!(
            openpgp::put_attestation_key_data(item, &[]),
            Err(Error::BadValue(tag))
        );
        if item != AttestationKeyData::Algorithm {
            for wrong in [width - 1, width + 1] {
                assert_eq!(
                    openpgp::put_attestation_key_data(item, &vec![0x11; wrong]),
                    Err(Error::BadValue(tag))
                );
            }
        }
    }
}

#[test]
fn a_generation_date_of_zero_is_not_specified() {
    assert_eq!(parse_generation_date(&[0; 4]), Ok(None));
    assert_eq!(parse_generation_date(&[1, 2, 3, 4]), Ok(Some(0x0102_0304)));
    for bad in [&[0; 3][..], &[0; 5]] {
        assert_eq!(parse_generation_date(bad), Err(Error::BadValue(0xdd)));
    }
}

#[test]
fn a_statement_extension_is_found_under_the_openpgp_arc_only() {
    let certificate = certificate(&[
        // The `PIV` arc with the same last arc, and one arc deeper.
        extension(&[3, 3], false, &[9]),
        extension(&[5, 3, 1], false, &[9]),
        extension(&[5, 3], false, &[5, 2, 4]),
        extension(&[5, 11], true, &[1]),
    ]);
    let find = |wanted| attestation::find_extension(&certificate, wanted);
    assert_eq!(
        find(AttestationExtension::Version),
        Ok(Some(&[5, 2, 4][..]))
    );
    assert_eq!(find(AttestationExtension::Cspn), Ok(Some(&[1][..])));
    assert_eq!(find(AttestationExtension::SerialNumber), Ok(None));
}

#[test]
fn a_statement_with_an_extension_twice_is_refused() {
    let one = extension(&[5, 4], false, &[0; 20]);
    let twice = certificate(&[one.clone(), one]);
    assert_eq!(
        attestation::find_extension(&twice, AttestationExtension::Fingerprint),
        Err(Error::DuplicateTag(4))
    );
}

#[test]
fn a_cardholder_name_is_a_utf8_string() {
    let name = der(0x0c, &["Doe<<Jos\u{e9}".as_bytes()]);
    assert_eq!(
        attestation::parse_cardholder_name(&name),
        Ok("Doe<<Jos\u{e9}")
    );
    let long = der(0x0c, &[&[b'a'; 200]]);
    assert_eq!(
        attestation::parse_cardholder_name(&long).map(str::len),
        Ok(200)
    );
    assert_eq!(attestation::parse_cardholder_name(&[0x0c, 0]), Ok(""));
    for bad in [
        &[][..],
        b"Doe",
        &[0x04, 1, b'a'],
        &[0x0c, 2, b'a'],
        &[0x0c, 1, b'a', b'b'],
        &[0x0c, 1, 0xff],
    ] {
        assert_eq!(
            attestation::parse_cardholder_name(bad),
            Err(Error::BadValue(1)),
            "{bad:?}"
        );
    }
}

#[test]
fn statement_integers_are_der_integers() {
    assert_eq!(
        attestation::parse_key_source(&[2, 1, 0]),
        Ok(KeySource::Imported)
    );
    assert_eq!(
        attestation::parse_key_source(&[2, 1, 1]),
        Ok(KeySource::Generated)
    );
    for bad in [&[1][..], &[2, 1, 2], &[2, 2, 1, 0]] {
        assert_eq!(
            attestation::parse_key_source(bad),
            Err(Error::BadValue(2)),
            "{bad:?}"
        );
    }
    let number = [2, 4, 1, 2, 3, 4];
    assert_eq!(
        attestation::parse_signature_counter(&number),
        Ok(0x0102_0304)
    );
    assert_eq!(attestation::parse_serial_number(&number), Ok(0x0102_0304));
    let negative = [2, 1, 0x80];
    assert_eq!(
        attestation::parse_signature_counter(&negative),
        Err(Error::BadValue(6))
    );
    assert_eq!(
        attestation::parse_serial_number(&negative),
        Err(Error::BadValue(7))
    );
}

#[test]
fn statement_octet_strings_are_read_bare_or_wrapped() {
    for value in [&[5, 3, 3][..], &[0x04, 3, 5, 3, 3]] {
        assert_eq!(attestation::parse_version(value), Ok([5, 3, 3]));
    }
    let fingerprint: [u8; 20] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    for value in [fingerprint.to_vec(), der(0x04, &[&fingerprint])] {
        assert_eq!(attestation::parse_fingerprint(&value), Ok(fingerprint));
    }
    for value in [&[1, 2, 3, 4][..], &[0x04, 4, 1, 2, 3, 4]] {
        assert_eq!(attestation::parse_generation_date(value), Ok([1, 2, 3, 4]));
    }
    // Four bytes that look like the start of an octet string are still four bytes.
    assert_eq!(
        attestation::parse_generation_date(&[0x04, 2, 7, 7]),
        Ok([0x04, 2, 7, 7])
    );
    for bad in [&[5, 3][..], &[0x04, 2, 5, 3], &[0x0c, 3, 5, 3, 3]] {
        assert_eq!(attestation::parse_version(bad), Err(Error::BadValue(3)));
    }
    assert_eq!(
        attestation::parse_fingerprint(&[0; 19]),
        Err(Error::BadValue(4))
    );
    assert_eq!(
        attestation::parse_generation_date(&[0; 5]),
        Err(Error::BadValue(5))
    );
}

#[test]
fn a_statements_touch_flag_and_form_factor_are_one_listed_byte() {
    for policy in TouchPolicy::ALL {
        for value in [&[policy.code()][..], &[0x04, 1, policy.code()]] {
            assert_eq!(attestation::parse_touch_policy(value), Ok(*policy));
        }
    }
    for bad in [&[][..], &[5], &[1, 0x20]] {
        assert_eq!(
            attestation::parse_touch_policy(bad),
            Err(Error::BadValue(8))
        );
    }
    assert_eq!(attestation::parse_form_factor(&[0]), Ok(None));
    for (byte, body) in [
        (1, FormFactor::KeychainUsbA),
        (2, FormFactor::NanoUsbA),
        (3, FormFactor::KeychainUsbC),
        (4, FormFactor::NanoUsbC),
        (5, FormFactor::KeychainLightningUsbC),
    ] {
        for value in [&[byte][..], &[0x04, 1, byte]] {
            assert_eq!(
                attestation::parse_form_factor(value),
                Ok(Some((body, Line::Standard)))
            );
        }
    }
    for bad in [&[][..], &[6], &[0x81], &[1, 1]] {
        assert_eq!(attestation::parse_form_factor(bad), Err(Error::BadValue(9)));
    }
}

/// `DER` writes a length in the fewest octets (`X.690` §10.1).
#[test]
fn a_cardholder_name_with_a_long_form_of_its_length_is_refused() {
    let short = [&[0x0c, 0x81, 0x7f][..], &[b'a'; 0x7f]].concat();
    let medium = [&[0x0c, 0x82, 0x00, 0x80][..], &[b'a'; 0x80]].concat();
    for bad in [
        &[0x0c, 0x81, 1, b'a'][..],
        &[0x0c, 0x82, 0, 1, b'a'],
        &short,
        &medium,
    ] {
        assert_eq!(
            attestation::parse_cardholder_name(bad),
            Err(Error::BadValue(1)),
            "{:?}",
            &bad[..4]
        );
    }
    for length in [0x7f, 0x80, 0xff, 0x100] {
        let name = der(0x0c, &[&vec![b'a'; length]]);
        assert_eq!(
            attestation::parse_cardholder_name(&name).map(str::len),
            Ok(length)
        );
    }
}
