//! The bytes of the `YubiHSM` Auth commands and the credential list, against the tag tables of the
//! `yubico:hsmauth-*` pages.

use ybkit::hsmauth::{self, Aes128Credential, Listed};
use ybkit::{Command, Error};

fn bytes(command: &Command) -> Vec<u8> {
    let mut out = vec![command.cla, command.ins, command.p1, command.p2];
    out.extend_from_slice(&command.data);
    out
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}

#[test]
fn the_commands_without_data() {
    assert_eq!(bytes(&hsmauth::list()), [0x00, 0x05, 0x00, 0x00]);
    assert_eq!(bytes(&hsmauth::version()), [0x00, 0x07, 0x00, 0x00]);
    assert_eq!(bytes(&hsmauth::reset()), [0x00, 0x06, 0xde, 0xad]);
    assert_eq!(
        bytes(&hsmauth::management_key_retries()),
        [0x00, 0x09, 0x00, 0x00]
    );
    assert_eq!(
        bytes(&hsmauth::select()),
        [
            0x00, 0xa4, 0x04, 0x00, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01
        ]
    );
}

#[test]
fn a_credential_is_added_in_the_order_of_the_table() {
    let command = hsmauth::add_aes128(
        &[1; 16],
        &Aes128Credential {
            label: "abc",
            enc: &[2; 16],
            mac: &[3; 16],
            password: &[4; 16],
            touch: true,
        },
    )
    .unwrap();
    let data = [
        tlv(0x7b, &[1; 16]),
        tlv(0x71, b"abc"),
        tlv(0x74, &[0x26]),
        tlv(0x75, &[2; 16]),
        tlv(0x76, &[3; 16]),
        tlv(0x73, &[4; 16]),
        tlv(0x7a, &[1]),
    ]
    .concat();
    assert_eq!((command.ins, command.p1, command.p2), (0x01, 0, 0));
    assert_eq!(command.data, data);
}

#[test]
fn a_credential_is_deleted_by_label() {
    let command = hsmauth::delete(&[5; 16], "a b").unwrap();
    assert_eq!((command.ins, command.p1, command.p2), (0x02, 0, 0));
    assert_eq!(
        command.data,
        [tlv(0x7b, &[5; 16]), tlv(0x71, b"a b")].concat()
    );
}

#[test]
fn a_management_key_change_is_36_bytes_of_data() {
    let command = hsmauth::change_management_key(&[6; 16], &[7; 16]).unwrap();
    assert_eq!((command.ins, command.p1, command.p2), (0x08, 0, 0));
    assert_eq!(command.data.len(), 0x24);
    assert_eq!(
        command.data,
        [tlv(0x7b, &[6; 16]), tlv(0x7b, &[7; 16])].concat()
    );
}

#[test]
fn a_label_is_1_to_64_bytes() {
    let longest = "x".repeat(64);
    assert!(hsmauth::delete(&[0; 16], &longest).is_ok());
    // 22 characters of three bytes are 66 bytes.
    for (label, error) in [
        (String::new(), Error::BadValue(0x71)),
        ("x".repeat(65), Error::NameTooLong(65)),
        ("€".repeat(22), Error::NameTooLong(66)),
    ] {
        assert_eq!(
            hsmauth::delete(&[0; 16], &label).unwrap_err(),
            error,
            "{label}"
        );
        let credential = Aes128Credential {
            label: &label,
            enc: &[0; 16],
            mac: &[0; 16],
            password: &[0; 16],
            touch: false,
        };
        assert_eq!(
            hsmauth::add_aes128(&[0; 16], &credential).unwrap_err(),
            error
        );
    }
}

/// `yubico:hsmauth-list-credentials`, its example.
#[test]
fn the_list_of_the_page_is_read() {
    let answer = [
        0x72, 0x07, 0x26, 0x00, 0x61, 0x62, 0x63, 0x00, 0x04, 0x72, 0x08, 0x26, 0x01, 0x77, 0x78,
        0x79, 0x7a, 0x00, 0x00,
    ];
    let listed = |touch, label: &str, retries| Listed {
        key_type: 0x26,
        touch,
        label: label.into(),
        retries,
    };
    assert_eq!(
        hsmauth::parse_list(&answer).unwrap(),
        [listed(0, "abc", 4), listed(1, "wxyz", 0)]
    );
    assert_eq!(hsmauth::parse_list(&[]).unwrap(), []);
    // A label with no zero byte after it is taken whole.
    assert_eq!(
        hsmauth::parse_list(&[0x72, 0x04, 0x26, 0x00, 0x61, 0x08]).unwrap(),
        [listed(0, "a", 8)]
    );
}

#[test]
fn a_malformed_list_is_refused() {
    for answer in [
        &[0x72][..],
        &[0x72, 0x05, 0x26, 0x00, 0x61],
        &[0x71, 0x04, 0x26, 0x00, 0x61, 0x08],
        &[0x72, 0x03, 0x26, 0x00, 0x08],
        &[0x72, 0x04, 0x26, 0x00, 0x00, 0x08],
        &[0x72, 0x02, 0x26, 0x00],
    ] {
        assert!(hsmauth::parse_list(answer).is_err(), "{answer:02x?}");
    }
}
