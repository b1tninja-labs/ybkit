//! `CTAPHID` framing against `fido:ctap-2.3§11.2`.

use ybkit::ctaphid::{self, Answer, HidError};

fn packet(bytes: &[u8]) -> [u8; ctaphid::PACKET_LENGTH] {
    let mut packet = [0; ctaphid::PACKET_LENGTH];
    packet[..bytes.len()].copy_from_slice(bytes);
    packet
}

#[test]
fn a_request_is_channel_command_length_data_and_zeros() {
    let sent = ctaphid::request(ctaphid::BROADCAST_CHANNEL, ctaphid::INIT, &[1, 2]).unwrap();
    assert_eq!(sent, packet(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 2, 1, 2]));
    assert!(ctaphid::request(1, ctaphid::INIT, &[0; 57]).is_ok());
    assert_eq!(
        ctaphid::request(1, ctaphid::INIT, &[0; 58]),
        Err(HidError::TooLong(58))
    );
}

#[test]
fn a_long_answer_is_joined_from_its_continuations() {
    let mut first = vec![0, 0, 0, 7, 0xc2, 0, 120];
    first.extend([0xaa; 57]);
    let mut second = vec![0, 0, 0, 7, 0];
    second.extend([0xbb; 59]);
    let third = [0, 0, 0, 7, 1, 0xcc, 0xcc, 0xcc, 0xcc, 0xee];
    let mut answer = Answer::new(7, 0xc2);
    assert_eq!(answer.push(&packet(&first)), Ok(None));
    assert_eq!(answer.push(&packet(&second)), Ok(None));
    let data = answer.push(&packet(&third)).unwrap().unwrap();
    assert_eq!(data.len(), 120);
    assert_eq!(&data[56..58], [0xaa, 0xbb]);
    assert_eq!(&data[115..], [0xbb, 0xcc, 0xcc, 0xcc, 0xcc]);
}

#[test]
fn other_channels_and_keepalives_are_passed_over() {
    let mut answer = Answer::new(7, 0xc2);
    assert_eq!(answer.push(&packet(&[0, 0, 0, 8, 0xc2, 0, 1, 9])), Ok(None));
    assert_eq!(answer.push(&packet(&[0, 0, 0, 7, 0xbb, 0, 1, 1])), Ok(None));
    assert_eq!(
        answer.push(&packet(&[0, 0, 0, 7, 0xc2, 0, 1, 5])),
        Ok(Some(vec![5]))
    );
}

#[test]
fn errors_and_disorder_are_refused() {
    assert_eq!(
        Answer::new(7, 0xc2).push(&packet(&[0, 0, 0, 7, 0xbf, 0, 1, 0x01])),
        Err(HidError::Device(1))
    );
    assert_eq!(
        Answer::new(7, 0xc2).push(&packet(&[0, 0, 0, 7, 0x86, 0, 0])),
        Err(HidError::Unexpected(0x86))
    );
    let mut answer = Answer::new(7, 0xc2);
    assert_eq!(answer.push(&packet(&[0, 0, 0, 7, 0xc2, 0, 100])), Ok(None));
    assert_eq!(
        answer.push(&packet(&[0, 0, 0, 7, 1])),
        Err(HidError::Unexpected(1))
    );
}

#[test]
fn an_init_answer_gives_the_channel_only_for_its_own_nonce() {
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut data = nonce.to_vec();
    data.extend([0x0a, 0x0b, 0x0c, 0x0d, 2, 5, 7, 4, 5]);
    assert_eq!(ctaphid::init_channel(&data, nonce), Ok(Some(0x0a0b_0c0d)));
    assert_eq!(ctaphid::init_channel(&data, [0; 8]), Ok(None));
    assert_eq!(
        ctaphid::init_channel(&data[..16], nonce),
        Err(HidError::ShortInit(16))
    );
}

#[test]
fn a_long_request_is_split_into_numbered_packets() {
    let data: Vec<u8> = (0..=199).collect();
    let packets = ctaphid::packets(0x0102_0304, ctaphid::CBOR, &data).unwrap();
    assert_eq!(packets.len(), 4);
    assert_eq!(packets[0][..7], [1, 2, 3, 4, 0x90, 0, 200]);
    assert_eq!(packets[0][7..], data[..57]);
    for (sequence, part) in [(0, 57..116), (1, 116..175)] {
        let packet = &packets[usize::from(sequence) + 1];
        assert_eq!(packet[..5], [1, 2, 3, 4, sequence]);
        assert_eq!(packet[5..], data[part]);
    }
    assert_eq!(packets[3][..5], [1, 2, 3, 4, 2]);
    assert_eq!(packets[3][5..30], data[175..]);
    assert!(packets[3][30..].iter().all(|&byte| byte == 0));
    // A short request is the one packet that `request` makes.
    assert_eq!(
        ctaphid::packets(1, ctaphid::CBOR, &[4]).unwrap(),
        [ctaphid::request(1, ctaphid::CBOR, &[4]).unwrap()]
    );
    assert_eq!(
        ctaphid::packets(1, ctaphid::CBOR, &[0; ctaphid::MESSAGE_LIMIT])
            .unwrap()
            .len(),
        129
    );
    assert_eq!(
        ctaphid::packets(1, ctaphid::CBOR, &[0; ctaphid::MESSAGE_LIMIT + 1]),
        Err(HidError::TooLong(7610))
    );
}
