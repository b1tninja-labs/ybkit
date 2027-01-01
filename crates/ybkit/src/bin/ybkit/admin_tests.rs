//! Every command line of `admin` over a fake terminal, card and `HID` device. Nothing real is
//! opened. The `PIN`s are invented for these tests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::rc::Rc;

use super::{Host, run};
use crate::pcsc::Transmit;

/// What happened, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Line,
    Open(String),
    Sent(Vec<u8>),
}

type Log = Rc<RefCell<Vec<Event>>>;

/// A card that plays back the answers given, in order, and records what it was sent.
struct FakeCard {
    log: Log,
    answers: VecDeque<Vec<u8>>,
}

impl Transmit for FakeCard {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, String> {
        self.log.borrow_mut().push(Event::Sent(command.to_vec()));
        self.answers
            .pop_front()
            .ok_or_else(|| "the fake card has no answer".to_owned())
    }
}

/// A `HID` device: answers `CTAPHID_INIT` with the capabilities given, then each `CTAPHID_CBOR`
/// request with the next reply, or with keepalives and the status given when there is none.
struct FakeHid {
    log: Log,
    capabilities: u8,
    status: u8,
    replies: VecDeque<Vec<u8>>,
    /// The length a request announced and what of it has arrived.
    request: (usize, usize),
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
        self.log.borrow_mut().push(Event::Sent(buffer.to_vec()));
        let packet = &buffer[1..];
        if packet[4] == 0x86 {
            let mut init = [0; 64];
            init[..7].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 17]);
            init[7..15].copy_from_slice(&packet[7..15]);
            init[15..19].copy_from_slice(&[0, 0, 0, 3]);
            init[7 + 16] = self.capabilities;
            self.reports.push_back(init);
            return Ok(buffer.len());
        }
        if packet[4] & 0x80 == 0 {
            self.request.1 += 59;
        } else {
            self.request = (usize::from(u16::from_be_bytes([packet[5], packet[6]])), 57);
        }
        if self.request.1 < self.request.0 {
            return Ok(buffer.len());
        }
        if let Some(reply) = self.replies.pop_front() {
            self.reports
                .extend(ybkit::ctaphid::packets(3, 0x90, &reply).unwrap());
        } else {
            // Many keepalives first, more than a read without a touch would pass over.
            let mut keepalive = [0; 64];
            keepalive[..8].copy_from_slice(&[0, 0, 0, 3, 0xbb, 0, 1, 2]);
            self.reports.extend(std::iter::repeat_n(keepalive, 400));
            let mut answer = [0; 64];
            answer[..8].copy_from_slice(&[0, 0, 0, 3, 0x90, 0, 1, self.status]);
            self.reports.push_back(answer);
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Fake {
    log: Log,
    said: Vec<String>,
    typed: VecDeque<String>,
    answers: VecDeque<Vec<u8>>,
    visible: bool,
    capabilities: u8,
    status: u8,
    replies: VecDeque<Vec<u8>>,
    /// What the random source gives, draw by draw.
    random: VecDeque<Vec<u8>>,
    /// What any file the command line names holds.
    file: Vec<u8>,
}

impl Host for Fake {
    type Hid = FakeHid;

    fn say(&mut self, line: &str) {
        self.said.push(line.to_owned());
    }

    fn input_visible(&self) -> bool {
        self.visible
    }

    fn read_line(&mut self) -> Result<String, String> {
        self.log.borrow_mut().push(Event::Line);
        self.typed
            .pop_front()
            .ok_or_else(|| "standard input ended; nothing was sent".to_owned())
    }

    fn readers(&mut self) -> Result<Vec<String>, String> {
        Ok(vec!["Fake Reader 0".to_owned(), "Fake Reader 1".to_owned()])
    }

    fn with_card(
        &mut self,
        reader: &str,
        session: &mut dyn FnMut(&mut dyn Transmit) -> Result<String, String>,
    ) -> Result<String, String> {
        self.log.borrow_mut().push(Event::Open(reader.to_owned()));
        let mut card = FakeCard {
            log: Rc::clone(&self.log),
            answers: std::mem::take(&mut self.answers),
        };
        let result = session(&mut card);
        self.answers = card.answers;
        result
    }

    fn now(&self) -> u64 {
        NOW
    }

    fn read_file(&mut self, _: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        Ok(zeroize::Zeroizing::new(self.file.clone()))
    }

    fn open_hid(&mut self, path: &str) -> Result<FakeHid, String> {
        self.log.borrow_mut().push(Event::Open(path.to_owned()));
        Ok(FakeHid {
            log: Rc::clone(&self.log),
            capabilities: self.capabilities,
            status: self.status,
            replies: std::mem::take(&mut self.replies),
            request: (0, 0),
            reports: VecDeque::new(),
        })
    }

    fn random(&mut self, buffer: &mut [u8]) -> Result<(), String> {
        let draw = self.random.pop_front().expect("an unexpected random draw");
        assert_eq!(draw.len(), buffer.len(), "the size of a random draw");
        buffer.copy_from_slice(&draw);
        Ok(())
    }
}

impl Fake {
    fn new(typed: &[&str], answers: &[&[u8]]) -> Self {
        Self {
            typed: typed.iter().map(|&line| line.to_owned()).collect(),
            answers: answers.iter().map(|answer| answer.to_vec()).collect(),
            capabilities: 0x05,
            ..Self::default()
        }
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.log
            .borrow()
            .iter()
            .filter_map(|event| match event {
                Event::Sent(bytes) => Some(bytes.clone()),
                _ => None,
            })
            .collect()
    }

    fn opened(&self) -> bool {
        self.log
            .borrow()
            .iter()
            .any(|event| matches!(event, Event::Open(_)))
    }

    /// Every typed line was read before anything was opened.
    fn asked_before_opening(&self) -> bool {
        let log = self.log.borrow();
        let open = log.iter().position(|e| matches!(e, Event::Open(_)));
        open.is_some_and(|at| !log[at..].contains(&Event::Line))
    }
}

/// The time the fake host tells. `NOW / 30` is 2 000 000 and `NOW / 60` is 1 000 000.
const NOW: u64 = 60_000_000;

#[path = "info_tests.rs"]
mod info;
#[path = "secret_tests.rs"]
mod secrets;

#[path = "fido_tests.rs"]
mod fido_rows;

#[path = "otp_write_tests.rs"]
mod otp_write;

#[path = "openpgp_manage_tests.rs"]
mod openpgp_manage;

#[path = "otp_slot_tests.rs"]
mod otp_slot;

#[path = "openpgp_retries_tests.rs"]
mod openpgp_retries;

#[path = "openpgp_keys_tests.rs"]
mod openpgp_keys;

fn go(words: &str, fake: &mut Fake) -> Result<String, String> {
    let words: Vec<&str> = words.split(' ').collect();
    run(&words, fake)
}

const OK: &[u8] = &[0x90, 0x00];

/// `SELECT` of the `OpenPGP` application.
const PGP_SELECT: &[u8] = &[0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1, 0];
const PGP_STATUS: &[u8] = &[0, 0xca, 0, 0xc4, 0];
const PGP_KDF: &[u8] = &[0, 0xca, 0, 0xf9, 0];
const PGP_TERMINATE: &[u8] = &[0, 0xe6, 0, 0];
const PGP_ACTIVATE: &[u8] = &[0, 0x44, 0, 0];
/// No `KDF`.
const NO_KDF: &[u8] = &[0x81, 1, 0, 0x90, 0x00];
const PIV_SELECT: &[u8] = &[0, 0xa4, 4, 0, 9, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 0];

/// The `PIN` status: `UTF-8`, longest 127, and the user's and admin's tries.
fn status(user: u8, admin: u8) -> Vec<u8> {
    vec![0, 127, 127, 127, user, 0, admin, 0x90, 0x00]
}

fn with_data(header: &[u8], data: &[&[u8]]) -> Vec<u8> {
    let data = data.concat();
    let mut bytes = header.to_vec();
    bytes.push(u8::try_from(data.len()).unwrap());
    bytes.extend(data);
    bytes
}

#[test]
fn openpgp_change_pin_and_change_admin_pin_send_change_reference_data() {
    for (action, old, new, reference) in [
        ("change-pin", "111222", "333444a", 0x81),
        ("change-admin-pin", "11112222", "33334444b", 0x83),
    ] {
        let mut fake = Fake::new(&[old, new, new], &[OK, &status(3, 3), NO_KDF, OK]);
        go(&format!("openpgp {action} --reader R"), &mut fake).unwrap();
        let change = with_data(&[0, 0x24, 0, reference], &[old.as_bytes(), new.as_bytes()]);
        assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF, &change]);
        assert!(fake.asked_before_opening());
        assert_eq!(fake.log.borrow()[3], Event::Open("R".to_owned()));
    }
}

#[test]
fn openpgp_unblock_pin_verifies_the_admin_pin_and_then_resets_the_counter() {
    let mut fake = Fake::new(
        &["11112222", "333444", "333444"],
        &[OK, &status(0, 3), NO_KDF, OK, OK],
    );
    go("openpgp unblock-pin --reader R", &mut fake).unwrap();
    let verify = with_data(&[0, 0x20, 0, 0x83], &[b"11112222"]);
    let set = with_data(&[0, 0x2c, 2, 0x81], &[b"333444"]);
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &verify, &set]
    );
}

#[test]
fn a_wrong_admin_pin_stops_the_unblock_and_the_tries_are_read_again() {
    let mut fake = Fake::new(
        &["11112222", "333444", "333444"],
        &[OK, &status(0, 3), NO_KDF, &[0x69, 0x82], &status(0, 2), OK],
    );
    let error = go("openpgp unblock-pin --reader R", &mut fake).unwrap_err();
    let verify = with_data(&[0, 0x20, 0, 0x83], &[b"11112222"]);
    assert_eq!(
        fake.sent(),
        [PGP_SELECT, PGP_STATUS, PGP_KDF, &verify, PGP_STATUS]
    );
    assert!(error.contains("6982"), "{error}");
    assert!(error.ends_with("Tries left: 2"), "{error}");
}

#[test]
fn openpgp_reset_verifies_the_admin_pin_then_terminates_and_activates() {
    let mut fake = Fake::new(
        &["ERASE-OPENPGP", "11112222"],
        &[OK, &status(3, 3), NO_KDF, OK, OK, OK],
    );
    go("openpgp reset --reader R", &mut fake).unwrap();
    let verify = with_data(&[0, 0x20, 0, 0x83], &[b"11112222"]);
    assert_eq!(
        fake.sent(),
        [
            PGP_SELECT,
            PGP_STATUS,
            PGP_KDF,
            &verify,
            PGP_TERMINATE,
            PGP_ACTIVATE
        ]
    );
    assert!(fake.asked_before_opening());
}

#[test]
fn openpgp_reset_with_a_blocked_admin_pin_sends_no_pin() {
    for typed in ["", "11112222"] {
        let mut fake = Fake::new(&["ERASE-OPENPGP", typed], &[OK, &status(0, 0), OK, OK]);
        go("openpgp reset --reader R", &mut fake).unwrap();
        assert_eq!(
            fake.sent(),
            [PGP_SELECT, PGP_STATUS, PGP_TERMINATE, PGP_ACTIVATE]
        );
    }
}

#[test]
fn openpgp_reset_never_blocks_the_admin_pin() {
    let mut fake = Fake::new(&["ERASE-OPENPGP", ""], &[OK, &status(0, 3), OK, OK]);
    let error = go("openpgp reset --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS]);
    assert!(error.contains("tries left: 3"), "{error}");

    // A wrong admin PIN is tried once, and nothing is erased.
    let mut fake = Fake::new(
        &["ERASE-OPENPGP", "11112222"],
        &[OK, &status(3, 3), NO_KDF, &[0x69, 0x82], &status(3, 2), OK],
    );
    let error = go("openpgp reset --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent().len(), 5);
    assert!(!fake.sent().contains(&PGP_TERMINATE.to_vec()));
    assert!(error.ends_with("Tries left: 2"), "{error}");
}

#[test]
fn an_openpgp_application_left_terminated_is_only_activated() {
    let mut fake = Fake::new(&["ERASE-OPENPGP", ""], &[&[0x62, 0x85], OK]);
    go("openpgp reset --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_ACTIVATE]);
}

#[test]
fn a_failed_activation_says_to_run_the_command_again() {
    // A status word, and a card that stops answering.
    for last in [Some(&[0x6f, 0x00][..]), None] {
        let blocked = status(0, 0);
        let mut answers: Vec<&[u8]> = vec![OK, &blocked, OK];
        answers.extend(last);
        let mut fake = Fake::new(&["ERASE-OPENPGP", ""], &answers);
        let error = go("openpgp reset --reader R", &mut fake).unwrap_err();
        assert!(error.contains("run this command again"), "{error}");
    }
}

#[test]
fn no_pin_is_compared_when_the_card_would_read_it_otherwise() {
    // A `KDF` of an algorithm that is not the card specification's.
    let kdf: &[u8] = &[0x81, 1, 2, 0x90, 0x00];
    let pin_block: &[u8] = &[0, 0x88, 127, 0x88, 3, 0, 3, 0x90, 0x00];
    let short: &[u8] = &[0, 8, 127, 8, 3, 0, 3, 0x90, 0x00];
    let cases: [(&str, &[&[u8]], &str); 6] = [
        ("KDF", &[OK, &status(3, 3), kdf], "KDF"),
        ("PIN block", &[OK, pin_block, NO_KDF], "PIN blocks"),
        ("too long", &[OK, short, NO_KDF], "at most 8"),
        ("blocked", &[OK, &status(0, 3), NO_KDF], "blocked"),
        ("no status", &[OK, &[0x6a, 0x88]], "6A88"),
        ("no KDF answer", &[OK, &status(3, 3), &[0x6f, 0x00]], "6F00"),
    ];
    for (name, answers, word) in cases {
        // An answer for the change too, so that sending it would succeed.
        let mut with_change = answers.to_vec();
        with_change.push(OK);
        let mut fake = Fake::new(&["111222333", "444555666", "444555666"], &with_change);
        let error = go("openpgp change-pin --reader R", &mut fake).unwrap_err();
        assert!(error.contains(word), "{name}: {error}");
        assert_eq!(fake.sent().len(), answers.len(), "{name}");
    }
    // The same stops the reset before anything is erased.
    let mut fake = Fake::new(
        &["ERASE-OPENPGP", "11112222"],
        &[OK, &status(3, 3), kdf, OK, OK, OK],
    );
    go("openpgp reset --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PGP_SELECT, PGP_STATUS, PGP_KDF]);
}

#[test]
fn a_card_that_answers_in_parts_is_asked_for_the_rest() {
    let mut fake = Fake::new(
        &["111222", "333444", "333444"],
        &[
            OK,
            &[0, 127, 127, 0x61, 4],
            &[127, 3, 0, 3, 0x90, 0],
            NO_KDF,
            OK,
        ],
    );
    go("openpgp change-pin --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent()[2], [0, 0xc0, 0, 0, 4]);
    assert_eq!(fake.sent().len(), 5);
}

/// Action, lines typed, `INS` and key reference, and the two fields.
type PivCase<'a> = (&'a str, &'a [&'a str], [u8; 2], &'a [u8], &'a [u8]);
/// Command, lines typed and the card's answers.
type SecretCase<'a> = (&'a str, &'a [&'a str], &'a [&'a [u8]]);

#[test]
fn piv_commands_send_the_standard_shapes_once() {
    let cases: [PivCase<'_>; 3] = [
        (
            "change-pin",
            &["111222", "3334445", "3334445"],
            [0x24, 0x80],
            b"111222\xff\xff",
            b"3334445\xff",
        ),
        (
            "change-puk",
            &["11112222", "33334444", "33334444"],
            [0x24, 0x81],
            b"11112222",
            b"33334444",
        ),
        (
            "unblock-pin",
            &["11112222", "333444", "333444"],
            [0x2c, 0x80],
            b"11112222",
            b"333444\xff\xff",
        ),
    ];
    for (action, typed, [ins, reference], first, second) in cases {
        let mut fake = Fake::new(typed, &[OK, OK]);
        go(&format!("piv {action} --reader R"), &mut fake).unwrap();
        let request = with_data(&[0, ins, 0, reference], &[first, second]);
        assert_eq!(fake.sent(), [PIV_SELECT, &request], "{action}");
        assert!(fake.asked_before_opening());
    }
}

#[test]
fn a_piv_failure_shows_the_tries_left_and_sends_nothing_more() {
    let cases: [([u8; 2], &str); 5] = [
        ([0x63, 0xc2], "PUK tries left: 2"),
        ([0x63, 0xcf], "PUK tries left: 15 or more"),
        ([0x69, 0x83], "PUK is blocked"),
        ([0x6a, 0x80], "refused the data"),
        ([0x6f, 0x00], "6F00"),
    ];
    for (answer, words) in cases {
        let mut fake = Fake::new(&["11112222", "333444", "333444"], &[OK, &answer, OK]);
        let error = go("piv unblock-pin --reader R", &mut fake).unwrap_err();
        assert!(error.contains(words), "{error}");
        assert_eq!(fake.sent().len(), 2);
    }
    // A failed SELECT sends nothing with a PIN in it.
    let mut fake = Fake::new(&["111222", "333444", "333444"], &[&[0x6a, 0x82], OK]);
    go("piv change-pin --reader R", &mut fake).unwrap_err();
    assert_eq!(fake.sent(), [PIV_SELECT]);
}

#[test]
fn piv_reset_sends_only_the_reset_and_says_that_it_blocks_nothing() {
    let mut fake = Fake::new(&["ERASE-PIV"], &[&[0x61, 0x11], OK]);
    go("piv reset --reader R", &mut fake).unwrap();
    assert_eq!(fake.sent(), [PIV_SELECT, &[0, 0xfb, 0, 0]]);

    let mut fake = Fake::new(&["ERASE-PIV"], &[OK, &[0x69, 0x85], OK]);
    let error = go("piv reset --reader R", &mut fake).unwrap_err();
    assert!(error.contains("6985"), "{error}");
    assert!(error.contains("must both be blocked"), "{error}");
    assert_eq!(fake.sent().len(), 2);
}

#[test]
fn oath_reset_selects_and_resets() {
    let mut fake = Fake::new(&["ERASE-OATH"], &[OK, OK]);
    go("oath reset --reader R", &mut fake).unwrap();
    assert_eq!(
        fake.sent(),
        [
            &[0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x21, 1][..],
            &[0, 4, 0xde, 0xad]
        ]
    );
    let mut fake = Fake::new(&["ERASE-OATH"], &[OK, &[0x69, 0x82]]);
    assert!(go("oath reset --reader R", &mut fake).is_err());
}

/// An output report: the report number, zero, then the packet.
fn report(start: &[u8]) -> Vec<u8> {
    let mut report = vec![0; 65];
    report[1..=start.len()].copy_from_slice(start);
    report
}

#[test]
fn fido_reset_sends_init_and_one_reset_after_the_replug() {
    let mut fake = Fake::new(&["ERASE-FIDO", ""], &[]);
    go("fido reset --device /dev/fake", &mut fake).unwrap();
    let sent = fake.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0][..8],
        report(&[0xff, 0xff, 0xff, 0xff, 0x86, 0, 8])[..8]
    );
    assert_eq!(sent[1], report(&[0, 0, 0, 3, 0x90, 0, 1, 7]));
    // The word, the replug, and only then the device.
    assert_eq!(
        fake.log.borrow()[..3],
        [
            Event::Line,
            Event::Line,
            Event::Open("/dev/fake".to_owned())
        ]
    );
}

#[test]
fn fido_reset_errors_are_explained_and_a_device_without_cbor_gets_no_reset() {
    for (status, words) in [
        (0x27, "denied"),
        (0x2f, "no touch"),
        (0x30, "more than 10 seconds"),
        (0x7f, "0x7f"),
    ] {
        let mut fake = Fake::new(&["ERASE-FIDO", ""], &[]);
        fake.status = status;
        let error = go("fido reset --device d", &mut fake).unwrap_err();
        assert!(error.contains(words), "{error}");
        assert_eq!(fake.sent().len(), 2);
    }
    let mut fake = Fake::new(&["ERASE-FIDO", ""], &[]);
    fake.capabilities = 0x01;
    go("fido reset --device d", &mut fake).unwrap_err();
    assert_eq!(fake.sent().len(), 1, "INIT only");
}

#[test]
fn an_erasing_command_without_its_word_opens_nothing() {
    for command in [
        "openpgp reset --reader R",
        "piv reset --reader R",
        "oath reset --reader R",
        "fido reset --device d",
    ] {
        let other = if command.starts_with("piv") {
            "ERASE-OATH"
        } else {
            "ERASE-PIV"
        };
        for typed in [
            &["yes", "", ""][..],
            &["erase-piv", "", ""],
            &["", "", ""],
            &[other, "", ""],
            &[],
        ] {
            let mut fake = Fake::new(typed, &[]);
            go(command, &mut fake).unwrap_err();
            assert!(!fake.opened(), "{command} {typed:?}");
        }
    }
}

#[test]
fn a_pin_that_cannot_be_right_opens_nothing() {
    let long = "1".repeat(128);
    let long = long.as_str();
    let cases: [(&str, &[&str]); 20] = [
        (
            "openpgp change-pin",
            &["\u{feff}111222", "333444", "333444"],
        ),
        ("openpgp change-pin", &["11122", "333444", "333444"]),
        ("openpgp change-pin", &["111222", "33344", "33344"]),
        ("openpgp change-pin", &["111222", "333444", "333445"]),
        ("openpgp change-pin", &["111222", long, long]),
        ("openpgp change-pin", &["111\t222", "333444", "333444"]),
        (
            "openpgp change-admin-pin",
            &["1111222", "33334444", "33334444"],
        ),
        (
            "openpgp change-admin-pin",
            &["11112222", "3333444", "3333444"],
        ),
        ("openpgp unblock-pin", &["1111222", "333444", "333444"]),
        ("openpgp unblock-pin", &["11112222", "33344", "33344"]),
        ("openpgp unblock-pin", &["11112222", "333444", "333443"]),
        ("piv change-pin", &["11122", "333444", "333444"]),
        ("piv change-pin", &["111222", "333444555", "333444555"]),
        ("piv change-pin", &["111222", "333444", "333443"]),
        ("piv change-pin", &["11122\u{e9}", "333444", "333444"]),
        ("piv change-puk", &["1111222", "33334444", "33334444"]),
        ("piv change-puk", &["11112222", "333344445", "333344445"]),
        ("piv unblock-pin", &["111222", "333444", "333444"]),
        ("piv unblock-pin", &["11112222", "33344", "33344"]),
        ("piv unblock-pin", &["11112222"]),
    ];
    for (command, typed) in cases {
        let mut fake = Fake::new(typed, &[]);
        let error = go(&format!("{command} --reader R"), &mut fake).unwrap_err();
        assert!(!fake.opened(), "{command} {typed:?}: {error}");
    }
    let mut fake = Fake::new(&["ERASE-OPENPGP", "1111222"], &[]);
    go("openpgp reset --reader R", &mut fake).unwrap_err();
    assert!(!fake.opened());
}

#[test]
fn no_secret_reaches_a_message() {
    let (old, new, odd) = ("sesame-old", "sesame-new", "sesame-odd");
    let blocked_user = status(0, 3);
    let cases: [SecretCase<'_>; 5] = [
        ("openpgp change-pin", &[old, new, odd], &[]),
        ("openpgp change-pin", &[old, new, new], &[OK, &[0x6a, 0x88]]),
        (
            "openpgp unblock-pin",
            &[old, new, new],
            &[OK, &blocked_user, NO_KDF, &[0x63, 0xc2]],
        ),
        (
            "piv change-pin",
            &["sesame-x", "sesame-y", "sesame-y"],
            &[OK],
        ),
        // The word is wrong: a PIN typed there is not repeated either.
        ("openpgp reset", &[old, new], &[]),
    ];
    for (command, typed, answers) in cases {
        let mut fake = Fake::new(typed, answers);
        let error = go(&format!("{command} --reader R"), &mut fake).unwrap_err();
        let everything = format!("{error}\n{}", fake.said.join("\n"));
        assert!(!everything.contains("sesame"), "{everything}");
    }
}

#[test]
fn any_other_command_line_is_refused_without_being_repeated() {
    for words in [
        "openpgp change-pin",
        "openpgp change-pin --reader",
        "openpgp change-pin --reader R 918273",
        "openpgp change-pin 918273 --reader R",
        "openpgp 918273 --reader R",
        "openpgp change-puk --reader R",
        "piv change-admin-pin --reader R",
        "piv reset --device R",
        "oath change-pin --reader R",
        "oath reset",
        "fido reset --reader R",
        "fido set-pin --device d",
        "readers 918273",
    ] {
        let mut fake = Fake::new(&["ERASE-PIV"], &[]);
        let error = go(words, &mut fake).unwrap_err();
        assert!(fake.log.borrow().is_empty(), "{words}");
        assert!(!error.contains("918273"), "{error}");
    }
    let mut fake = Fake::new(&["ERASE-PIV", "ERASE-FIDO", ""], &[]);
    assert!(run(&["piv", "reset", "--reader", ""], &mut fake).is_err());
    assert!(run(&["fido", "reset", "--device", ""], &mut fake).is_err());
    assert!(fake.log.borrow().is_empty());
}

#[test]
fn visible_typing_is_warned_of_before_each_secret() {
    let mut fake = Fake::new(&["111222", "333444", "333444"], &[OK, OK]);
    fake.visible = true;
    go("piv change-pin --reader R", &mut fake).unwrap();
    let warnings = fake.said.iter().filter(|l| l.contains("VISIBLE")).count();
    assert_eq!(warnings, 3);
}

#[test]
fn readers_are_listed_and_none_is_opened() {
    let mut fake = Fake::new(&[], &[]);
    assert_eq!(
        go("readers", &mut fake).unwrap(),
        "Fake Reader 0\nFake Reader 1"
    );
    assert!(fake.log.borrow().is_empty());
}

#[test]
fn a_command_is_built_in_one_buffer() {
    let command = ybkit::Command {
        cla: 0,
        ins: 0x20,
        p1: 0,
        p2: 0x80,
        data: vec![0x31; 8],
    };
    let bytes = super::apdu(&command, true).unwrap();
    assert_eq!(bytes.len(), 14);
    // Grown byte by byte it would have left copies of the data behind.
    assert_eq!(bytes.capacity(), 14);
}

#[path = "mode_sd_tests.rs"]
mod mode_sd;

#[path = "hsmauth_tests.rs"]
mod hsmauth;
