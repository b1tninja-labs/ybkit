//! Why bytes could not be read or written.

use std::fmt;

/// A malformed message, or a value that cannot be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The data ends inside a tag, a length or a value.
    Truncated,
    /// A length of 128 or more. The documents give one length byte and no longer form.
    UnsupportedLength(usize),
    /// A leading total-length byte that is not the number of bytes after it.
    WrongTotal {
        /// What the byte says.
        declared: usize,
        /// What follows it.
        actual: usize,
    },
    /// A tag that may appear once appeared again.
    DuplicateTag(u8),
    /// A tag that does not belong in this answer.
    UnknownTag(u8),
    /// A value whose width or content is not the one the document gives for its tag.
    BadValue(u8),
    /// A different tag from the one required here.
    UnexpectedTag {
        /// The tag required.
        expected: u8,
        /// The tag found.
        found: u8,
    },
    /// A credential name longer than the 64 bytes the specification allows.
    NameTooLong(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("the data ends early"),
            Self::UnsupportedLength(n) => write!(f, "length {n} needs a form no document gives"),
            Self::WrongTotal { declared, actual } => {
                write!(f, "total length says {declared}, {actual} bytes follow")
            }
            Self::DuplicateTag(tag) => write!(f, "tag {tag:#04x} appears twice"),
            Self::UnknownTag(tag) => write!(f, "tag {tag:#04x} is not expected here"),
            Self::BadValue(tag) => write!(f, "tag {tag:#04x} has the wrong width or value"),
            Self::UnexpectedTag { expected, found } => {
                write!(f, "expected tag {expected:#04x}, found {found:#04x}")
            }
            Self::NameTooLong(n) => write!(f, "a name of {n} bytes is over 64"),
        }
    }
}

impl std::error::Error for Error {}
