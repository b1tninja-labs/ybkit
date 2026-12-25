//! Yubico's `PIV` commands and answers. All key bytes are invented.

use ybkit::Error;
use ybkit::management::{FormFactor, Line};
use ybkit::piv::attestation::{self, AttestationExtension};
use ybkit::piv::command::{self, Command, PrivateKey};
use ybkit::piv::response::{self, Metadata};
use ybkit::piv::{ManagementKeyTouch, PinPolicy, TouchPolicy};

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
    let mut data = vec![0x01, 1, 0xa1, 0x02, 2, 0xb1, 0xb2, 0x03, 1, 0xc1];
    data.extend([0x04, 0x82, 0x01, 0x2c]);
    data.extend([0x77; 300]);
    data.extend([0x05, 1, 0xd1, 0x06, 2, 0xe1, 0xe2]);
    assert_eq!(
        response::parse_metadata(&data),
        Ok(Metadata {
            algorithm: Some(vec![0xa1]),
            policy: Some(vec![0xb1, 0xb2]),
            origin: Some(vec![0xc1]),
            public_key: Some(vec![0x77; 300]),
            default_value: Some(vec![0xd1]),
            retries: Some(vec![0xe1, 0xe2]),
        })
    );
    assert_eq!(response::parse_metadata(&[]), Ok(Metadata::default()));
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
        (&[0x01, 0, 0x01, 0], Error::DuplicateTag(0x01)),
    ] {
        assert_eq!(response::parse_metadata(data), Err(error), "{data:02x?}");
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
