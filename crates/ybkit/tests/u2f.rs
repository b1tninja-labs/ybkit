//! The `U2F` set-`PIN` message, byte for byte. The `PIN`s are invented.

use ybkit::ctaphid;
use ybkit::u2f::set_pin;

#[test]
fn a_first_pin_is_the_length_and_the_pin() {
    assert_eq!(
        set_pin(None, b"abcdef").unwrap(),
        [
            0, 0x44, 0, 0, 0, 0, 7, 6, b'a', b'b', b'c', b'd', b'e', b'f'
        ]
    );
}

#[test]
fn a_change_puts_the_current_pin_before_the_new_one() {
    assert_eq!(
        set_pin(Some(b"abcdef"), b"ghijklm").unwrap(),
        [
            0, 0x44, 0, 0, 0, 0, 14, 7, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j',
            b'k', b'l', b'm'
        ]
    );
}

#[test]
fn a_pin_outside_6_to_32_bytes_builds_nothing() {
    let long = [b'x'; 33];
    for (current, new) in [
        (None, &b"abcde"[..]),
        (None, &long[..]),
        (Some(&b"abcde"[..]), &b"abcdef"[..]),
        (Some(&long[..]), &b"abcdef"[..]),
        (Some(&b""[..]), &b"abcdef"[..]),
    ] {
        assert_eq!(set_pin(current, new), None);
    }
    assert!(set_pin(Some(&long[..32]), &long[..32]).is_some());
}

#[test]
fn the_message_command_and_the_flag_that_denies_it() {
    assert_eq!(ctaphid::MSG, 0x83);
    assert_eq!(ctaphid::CAPABILITY_NMSG, 0x08);
}
