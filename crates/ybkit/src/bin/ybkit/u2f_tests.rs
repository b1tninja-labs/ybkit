//! `fido access change-pin --u2f` over a fake terminal and `HID` device. Nothing real is opened. The
//! `PIN`s are invented for these tests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::rc::Rc;

use crate::admin::{Host, run};
use crate::pcsc::Transmit;

#[derive(Default)]
struct Log {
    opened: Vec<String>,
    /// Every report written.
    sent: Vec<Vec<u8>>,
}

/// Answers `CTAPHID_INIT` with `capabilities`, then each `CTAPHID_MSG` with `answer` under the
/// command byte `command`.
struct FakeHid {
    log: Rc<RefCell<Log>>,
    capabilities: u8,
    command: u8,
    answer: Vec<u8>,
    wanted: usize,
    reports: VecDeque<[u8; 64]>,
}

impl Read for FakeHid {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(report) = self.reports.pop_front() else {
            return Ok(0);
        };
        buffer[..64].copy_from_slice(&report);
        Ok(64)
    }
}

impl Write for FakeHid {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.log.borrow_mut().sent.push(buffer.to_vec());
        let mut answer = [0; 64];
        if buffer[5] == 0x86 {
            answer[..7].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 17]);
            answer[7..15].copy_from_slice(&buffer[8..16]);
            answer[15..19].copy_from_slice(&[0, 0, 0, 3]);
            answer[23] = self.capabilities;
            self.reports.push_back(answer);
            return Ok(buffer.len());
        }
        // A first packet says how much follows; answer once all of it is here.
        if buffer[5] & 0x80 != 0 {
            self.wanted = usize::from(u16::from_be_bytes([buffer[6], buffer[7]]));
            self.wanted = self.wanted.saturating_sub(57);
        } else {
            self.wanted = self.wanted.saturating_sub(59);
        }
        if self.wanted == 0 {
            answer[..4].copy_from_slice(&[0, 0, 0, 3]);
            answer[4] = self.command;
            answer[6] = u8::try_from(self.answer.len()).unwrap();
            answer[7..7 + self.answer.len()].copy_from_slice(&self.answer);
            self.reports.push_back(answer);
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Fake {
    log: Rc<RefCell<Log>>,
    said: Vec<String>,
    typed: VecDeque<String>,
    capabilities: u8,
    command: u8,
    answer: Vec<u8>,
}

impl Host for Fake {
    type Hid = FakeHid;

    fn say(&mut self, line: &str) {
        self.said.push(line.to_owned());
    }

    fn input_visible(&self) -> bool {
        false
    }

    fn read_line(&mut self) -> Result<String, String> {
        assert!(
            self.log.borrow().opened.is_empty(),
            "asked after the device was opened"
        );
        self.typed.pop_front().ok_or_else(|| "ended".to_owned())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        panic!("the U2F PIN asks for no reader")
    }

    fn with_card(
        &mut self,
        _: &str,
        _: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        panic!("the U2F PIN opens no card")
    }

    fn now(&self) -> u64 {
        0
    }

    fn random(&mut self, _: &mut [u8]) -> Result<(), String> {
        panic!("the U2F PIN needs no random bytes")
    }

    fn open_hid(&mut self, path: &str) -> Result<FakeHid, String> {
        self.log.borrow_mut().opened.push(path.to_owned());
        Ok(FakeHid {
            log: Rc::clone(&self.log),
            capabilities: self.capabilities,
            command: self.command,
            answer: self.answer.clone(),
            wanted: 0,
            reports: VecDeque::new(),
        })
    }
}

fn fake(typed: &[&str], answer: &[u8]) -> Fake {
    Fake {
        log: Rc::default(),
        said: Vec::new(),
        typed: typed.iter().map(|&line| line.to_owned()).collect(),
        capabilities: 0x05,
        command: 0x83,
        answer: answer.to_vec(),
    }
}

fn go(words: &str, fake: &mut Fake) -> Result<String, String> {
    let words: Vec<&str> = words.split(' ').collect();
    run(&words, fake)
}

const CHANGE: &str = "fido access change-pin --u2f --device /dev/fake";
const FIRST: &str = "fido access change-pin --u2f --no-current-pin --device /dev/fake";
const OLD: &str = "oldpin1";
const NEW: &str = "newpin12";
const OK: [u8; 2] = [0x90, 0x00];

/// The reports after `CTAPHID_INIT`.
fn after_init(fake: &Fake) -> Vec<Vec<u8>> {
    let sent = &fake.log.borrow().sent;
    assert_eq!(sent.first().map(|report| report[5]), Some(0x86));
    sent[1..].to_vec()
}

/// The first output report of a `CTAPHID_MSG` of `length` bytes on channel 3.
fn first_report(length: u8, data: &[u8]) -> Vec<u8> {
    let mut report = vec![0; 65];
    report[1..8].copy_from_slice(&[0, 0, 0, 3, 0x83, 0, length]);
    report[8..8 + data.len()].copy_from_slice(data);
    report
}

#[test]
fn a_change_is_one_extended_length_message_with_both_pins() {
    let mut key = fake(&["CHANGE-U2F-PIN", OLD, NEW, NEW], &OK);
    assert_eq!(go(CHANGE, &mut key).unwrap(), "the U2F PIN is set");
    let mut message = vec![0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 16, 8];
    message.extend(b"oldpin1newpin12");
    assert_eq!(after_init(&key), [first_report(23, &message)]);
    assert_eq!(key.log.borrow().opened, ["/dev/fake"]);
    assert!(key.said[0].contains("THREE wrong"));
    assert!(key.said[0].contains("ends FIPS"));
    assert!(
        !key.said
            .iter()
            .any(|line| line.contains(OLD) || line.contains(NEW))
    );
}

#[test]
fn a_first_pin_asks_for_no_current_one() {
    let mut key = fake(&["SET-U2F-PIN", NEW, NEW], &OK);
    go(FIRST, &mut key).unwrap();
    let mut message = vec![0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 9, 8];
    message.extend(NEW.as_bytes());
    assert_eq!(after_init(&key), [first_report(16, &message)]);
    assert!(key.typed.is_empty());
    assert!(key.said[0].contains("cannot be removed"));
}

#[test]
fn the_longest_pins_take_a_second_packet() {
    let old = "a".repeat(32);
    let new = "b".repeat(32);
    let mut key = fake(&["CHANGE-U2F-PIN", &old, &new, &new], &OK);
    go(CHANGE, &mut key).unwrap();
    let mut message = vec![0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 65, 32];
    message.extend(old.as_bytes());
    message.extend(new.as_bytes());
    let mut second = vec![0; 65];
    second[1..6].copy_from_slice(&[0, 0, 0, 3, 0]);
    second[6..6 + message.len() - 57].copy_from_slice(&message[57..]);
    assert_eq!(after_init(&key), [first_report(72, &message[..57]), second]);
}

#[test]
fn refusals_before_the_device_is_opened() {
    let long = "x".repeat(33);
    for (words, typed) in [
        (CHANGE, &["SET-U2F-PIN"][..]),
        (FIRST, &["CHANGE-U2F-PIN"]),
        (CHANGE, &["CHANGE-U2F-PIN", ""]),
        (CHANGE, &["CHANGE-U2F-PIN", "five5", NEW, NEW]),
        (CHANGE, &["CHANGE-U2F-PIN", OLD, "five5", "five5"]),
        (CHANGE, &["CHANGE-U2F-PIN", OLD, &long, &long]),
        (
            CHANGE,
            &["CHANGE-U2F-PIN", OLD, "pin\twith-tab", "pin\twith-tab"],
        ),
        (
            CHANGE,
            &["CHANGE-U2F-PIN", OLD, "caf\u{e9}-pin", "caf\u{e9}-pin"],
        ),
        (CHANGE, &["CHANGE-U2F-PIN", OLD, NEW, "newpin13"]),
        (FIRST, &["SET-U2F-PIN", NEW, "newpin13"]),
        ("fido access change-pin --u2f", &[]),
        ("fido access change-pin --no-current-pin --device d", &[]),
        (
            "fido access change-pin --u2f --device d --no-current-pin",
            &[],
        ),
    ] {
        let mut key = fake(typed, &OK);
        let error = go(words, &mut key).unwrap_err();
        assert!(key.log.borrow().opened.is_empty(), "{words}: {error}");
        assert!(!error.contains(OLD) && !error.contains("five5"), "{error}");
    }
}

#[test]
fn each_refusal_of_the_key_is_said_and_nothing_is_sent_again() {
    for (answer, why) in [
        (&[0x63, 0xc0][..], "current PIN is wrong"),
        (&[0x69, 0x83], "blocked"),
        (&[0x67, 0x00], "this length"),
        (&[0x6d, 0x00], "has no U2F PIN"),
        (&[0x69, 0x85], "6985"),
        (&[0x00, 0x90, 0x00], "not a status word"),
        (&[0x90], "not a status word"),
        (&[], "not a status word"),
    ] {
        let mut key = fake(&["CHANGE-U2F-PIN", OLD, NEW, NEW], answer);
        let error = go(CHANGE, &mut key).unwrap_err();
        assert!(error.contains(why), "{answer:02x?}: {error}");
        assert!(!error.contains(OLD) && !error.contains(NEW), "{error}");
        assert_eq!(after_init(&key).len(), 1);
    }
}

#[test]
fn a_broken_exchange_says_that_the_outcome_is_unknown() {
    let mut key = fake(&["CHANGE-U2F-PIN", OLD, NEW, NEW], &[0x01]);
    // `CTAPHID_ERROR`.
    key.command = 0xbf;
    let error = go(CHANGE, &mut key).unwrap_err();
    assert!(error.contains("unknown"), "{error}");
    assert_eq!(after_init(&key).len(), 1);
}

#[test]
fn a_device_without_u2f_messages_gets_no_pin() {
    let mut key = fake(&["CHANGE-U2F-PIN", OLD, NEW, NEW], &OK);
    key.capabilities = 0x0c;
    let error = go(CHANGE, &mut key).unwrap_err();
    assert!(error.contains("only CTAPHID_INIT"), "{error}");
    assert_eq!(after_init(&key), Vec::<Vec<u8>>::new());
}
