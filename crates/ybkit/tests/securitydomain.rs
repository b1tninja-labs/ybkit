//! The Security Domain's `GET DATA` and key information, and the mode record. The bytes are written
//! out from the pages named in the modules.

use ybkit::management::Mode;
use ybkit::securitydomain::{KeyInformation, get_data, key_information};

#[test]
fn get_data_puts_the_tag_in_p1_and_p2() {
    let command = get_data(0x9f7f);
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0x00, 0xca, 0x9f, 0x7f)
    );
    assert_eq!(command.data, [] as [u8; 0]);
}

#[test]
fn key_information_is_read_with_or_without_its_template() {
    let inside = [0xc0, 6, 1, 3, 0x88, 0x10, 0x88, 0x10];
    let mut wrapped = vec![0xe0, 8];
    wrapped.extend(inside);
    let expected = vec![KeyInformation {
        id: 1,
        version: 3,
        components: vec![(0x88, 0x10), (0x88, 0x10)],
    }];
    assert_eq!(key_information(&inside), Some(expected.clone()));
    assert_eq!(key_information(&wrapped), Some(expected));
    for bad in [
        &[0xc0, 2, 1, 3][..],
        &[0xc0, 3, 1, 3, 0x88],
        &[0xc0, 4, 1, 3, 0xff, 0x88],
        &[0xc0, 4, 1, 3, 0x88],
        &[0xc1, 4, 1, 3, 0x88, 0x10],
        &[0xc0],
    ] {
        assert_eq!(key_information(bad), None, "{bad:02x?}");
    }
}

#[test]
fn the_mode_record_and_command() {
    for (number, mode) in Mode::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(mode.record(15)[0]), number);
    }
    let command = Mode::OtpCcid.command(20);
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0x00, 0x01, 0x11, 0x00)
    );
    assert_eq!(command.data, [2, 20, 0, 0]);
}
