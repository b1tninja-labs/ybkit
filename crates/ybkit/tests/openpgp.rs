//! The `OpenPGP` commands, byte for byte against the pages. All certificate bytes are invented.

use ybkit::openpgp::{
    self, AttestationKeyData, AttestedKey, MAX_CERTIFICATE_LENGTH, TouchPolicy, TouchTarget,
    parse_generation_date, parse_touch_policy,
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
