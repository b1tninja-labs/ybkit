//! The `YubiHSM` Auth applet: its commands and its credential list, for `AES-128` credentials.
//! Sources: `yubico:hsmauth-add-credential`, `hsmauth-delete-credential`, `hsmauth-list-credentials`,
//! `hsmauth-change-mgmt-key`, `hsmauth-mgmt-key-retries`, `hsmauth-version` and `hsmauth-reset`.
//! Where the pages disagree with themselves, their tag tables are followed (`docs/sources.md`).
//!
//! The pages give no asymmetric credential and no derivation of keys from a password, so neither is
//! here. Session keys (`INS` `03`) are not built.

use crate::codes::codes;
use crate::{Command, Error, tlv};

/// The applet identifier sent with `SELECT`. No documentation page gives it: this one value was
/// read from Yubico's rendered source view, with the owner's approval (`docs/sources.md`).
pub const AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01];
/// `P1` of the reset command.
pub const RESET_P1: u8 = 0xde;
/// `P2` of the reset command.
pub const RESET_P2: u8 = 0xad;
/// The key type of an `AES-128` credential, the only one the pages give.
pub const AES128: u8 = 0x26;
/// The width of a management key, an `ENC` key, a `MAC` key and a credential password.
pub const KEY_LENGTH: usize = 16;
/// The longest label, in bytes.
pub const LABEL_LIMIT: usize = 64;

codes! {
    /// `INS` bytes of the commands built here.
    Instruction {
        /// Adds a credential.
        Add = 0x01,
        /// Deletes a credential.
        Delete = 0x02,
        /// Lists the credentials.
        List = 0x05,
        /// Returns the applet to its factory state.
        Reset = 0x06,
        /// Reads the applet version.
        Version = 0x07,
        /// Replaces the management key.
        ChangeManagementKey = 0x08,
        /// Reads how many management key tries are left.
        ManagementKeyRetries = 0x09,
    }
}

codes! {
    /// `TLV` tags in command and response data.
    Tag {
        /// A credential label.
        Label = 0x71,
        /// One entry of the list.
        ListEntry = 0x72,
        /// A credential password.
        Password = 0x73,
        /// A key type.
        KeyType = 0x74,
        /// An `ENC` key.
        EncKey = 0x75,
        /// A `MAC` key.
        MacKey = 0x76,
        /// Whether a touch is needed.
        Touch = 0x7a,
        /// A management key.
        ManagementKey = 0x7b,
    }
}

const fn plain(instruction: Instruction, p1: u8, p2: u8, data: Vec<u8>) -> Command {
    Command {
        cla: 0x00,
        ins: instruction.code(),
        p1,
        p2,
        data,
    }
}

/// `SELECT` the applet, in the form the other applets are selected with.
#[must_use]
pub fn select() -> Command {
    Command {
        cla: 0x00,
        ins: 0xa4,
        p1: 0x04,
        p2: 0x00,
        data: AID.to_vec(),
    }
}

/// List the credentials.
#[must_use]
pub const fn list() -> Command {
    plain(Instruction::List, 0, 0, Vec::new())
}

/// Read the applet version.
#[must_use]
pub const fn version() -> Command {
    plain(Instruction::Version, 0, 0, Vec::new())
}

/// Read how many management key tries are left.
#[must_use]
pub const fn management_key_retries() -> Command {
    plain(Instruction::ManagementKeyRetries, 0, 0, Vec::new())
}

/// Erase every credential and put the management key back to sixteen zero bytes.
#[must_use]
pub const fn reset() -> Command {
    plain(Instruction::Reset, RESET_P1, RESET_P2, Vec::new())
}

/// Room for the longest data built here, so that a secret is never moved to a larger buffer.
const ROOM: usize = 160;

fn entry(data: &mut Vec<u8>, tag: Tag, value: &[u8]) -> Result<(), Error> {
    tlv::push(data, tag.code(), &[value])
}

fn label_entry(data: &mut Vec<u8>, label: &[u8]) -> Result<(), Error> {
    if label.len() > LABEL_LIMIT {
        return Err(Error::NameTooLong(label.len()));
    }
    if label.is_empty() {
        return Err(Error::BadValue(Tag::Label.code()));
    }
    entry(data, Tag::Label, label)
}

/// A new `AES-128` credential. `Debug` is not derived: it holds keys.
#[derive(Clone, Copy)]
pub struct Aes128Credential<'a> {
    /// 1 to [`LABEL_LIMIT`] bytes of `UTF-8`.
    pub label: &'a str,
    /// The long-lived `ENC` key.
    pub enc: &'a [u8; KEY_LENGTH],
    /// The long-lived `MAC` key.
    pub mac: &'a [u8; KEY_LENGTH],
    /// What later has to be given to use the credential.
    pub password: &'a [u8; KEY_LENGTH],
    /// Whether using it needs a touch.
    pub touch: bool,
}

/// Add a credential, authenticated by the management key. The data holds every secret given.
///
/// # Errors
///
/// A label that is empty or longer than [`LABEL_LIMIT`].
pub fn add_aes128(
    management_key: &[u8; KEY_LENGTH],
    credential: &Aes128Credential<'_>,
) -> Result<Command, Error> {
    let label = credential.label.as_bytes();
    let mut data = Vec::with_capacity(ROOM);
    // Refuse the label before any secret is copied.
    label_entry(&mut Vec::new(), label)?;
    entry(&mut data, Tag::ManagementKey, management_key)?;
    label_entry(&mut data, label)?;
    entry(&mut data, Tag::KeyType, &[AES128])?;
    entry(&mut data, Tag::EncKey, credential.enc)?;
    entry(&mut data, Tag::MacKey, credential.mac)?;
    entry(&mut data, Tag::Password, credential.password)?;
    entry(&mut data, Tag::Touch, &[u8::from(credential.touch)])?;
    Ok(plain(Instruction::Add, 0, 0, data))
}

/// Delete the credential with this label, authenticated by the management key.
///
/// # Errors
///
/// A label that is empty or longer than [`LABEL_LIMIT`].
pub fn delete(management_key: &[u8; KEY_LENGTH], label: &str) -> Result<Command, Error> {
    let mut data = Vec::with_capacity(ROOM);
    label_entry(&mut Vec::new(), label.as_bytes())?;
    entry(&mut data, Tag::ManagementKey, management_key)?;
    label_entry(&mut data, label.as_bytes())?;
    Ok(plain(Instruction::Delete, 0, 0, data))
}

/// Replace the management key: the current one, then the new one, under the same tag.
///
/// # Errors
///
/// None for keys of this width.
pub fn change_management_key(
    current: &[u8; KEY_LENGTH],
    new: &[u8; KEY_LENGTH],
) -> Result<Command, Error> {
    let mut data = Vec::with_capacity(ROOM);
    entry(&mut data, Tag::ManagementKey, current)?;
    entry(&mut data, Tag::ManagementKey, new)?;
    Ok(plain(Instruction::ChangeManagementKey, 0, 0, data))
}

/// One credential of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The key type byte; [`AES128`] is the one the pages give.
    pub key_type: u8,
    /// The touch byte: 0 not needed, 1 needed.
    pub touch: u8,
    /// The label, without the zero byte that ends it in the page's example.
    pub label: Vec<u8>,
    /// Tries left for this credential's password.
    pub retries: u8,
}

/// Read the answer to [`list`]: entries of key type, touch, label and tries left.
///
/// # Errors
///
/// Data that ends early, another tag, or an entry too short to hold a label.
pub fn parse_list(mut data: &[u8]) -> Result<Vec<Listed>, Error> {
    let mut listed = Vec::new();
    while !data.is_empty() {
        let value = tlv::expect(&mut data, Tag::ListEntry.code())?;
        let [key_type, touch, label @ .., retries] = value else {
            return Err(Error::BadValue(Tag::ListEntry.code()));
        };
        let label = label.strip_suffix(&[0]).unwrap_or(label);
        if label.is_empty() {
            return Err(Error::BadValue(Tag::ListEntry.code()));
        }
        listed.push(Listed {
            key_type: *key_type,
            touch: *touch,
            label: label.to_vec(),
            retries: *retries,
        });
    }
    Ok(listed)
}
