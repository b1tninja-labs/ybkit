//! The `PIV` commands past the `PIN`s and the reset: management key, retries, keys, certificates and
//! data objects. Standard `PIV` is from `nist:sp800-73pt1-5`, `sp800-73pt2-5` and `sp800-78-5`; the
//! vendor commands are `ybkit::piv`'s, from the `yubico` pages.
//!
//! The order is that of the other commands: read the command line and any file, ask for the
//! confirmation word, ask for the management key and the `PIN`, and only then open the reader.
//! A change is preceded by the management key's authentication, and nothing is tried twice.

mod card;
pub mod certs;
mod import;
mod keys;
mod mgmt;
mod objects;
pub mod x509;

use ybkit::piv::auth::ManagementKeyAlgorithm;
use ybkit::piv::{KeyAlgorithm, PinPolicy, SLOT_ATTESTATION, TouchPolicy};

use crate::admin::{self, Host};

/// A key slot, or none for a word that names no slot.
fn slot(word: &str) -> Option<u8> {
    let slot = u8::from_str_radix(word, 16).ok()?;
    let listed = matches!(
        slot,
        0x9a | 0x9c | 0x9d | 0x9e | SLOT_ATTESTATION | 0x82..=0x95
    );
    (word.len() == 2 && listed).then_some(slot)
}

fn key_algorithm(word: &str) -> Option<KeyAlgorithm> {
    Some(match word {
        "rsa1024" => KeyAlgorithm::Rsa1024,
        "rsa2048" => KeyAlgorithm::Rsa2048,
        "rsa3072" => KeyAlgorithm::Rsa3072,
        "rsa4096" => KeyAlgorithm::Rsa4096,
        "eccp256" => KeyAlgorithm::EccP256,
        "eccp384" => KeyAlgorithm::EccP384,
        _ => return None,
    })
}

fn management_algorithm(word: &str) -> Option<ManagementKeyAlgorithm> {
    Some(match word {
        "tdes" => ManagementKeyAlgorithm::TripleDes,
        "aes128" => ManagementKeyAlgorithm::Aes128,
        "aes192" => ManagementKeyAlgorithm::Aes192,
        "aes256" => ManagementKeyAlgorithm::Aes256,
        _ => return None,
    })
}

/// The `PIN` and touch policy of a new key; `None` leaves the slot's own.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policies {
    pin: Option<PinPolicy>,
    touch: Option<TouchPolicy>,
}

/// The options after the positional words: `--name value` and flags, each at most once.
struct Options<'a> {
    words: Vec<&'a str>,
    values: Vec<(&'a str, &'a str)>,
    flags: Vec<&'a str>,
}

impl<'a> Options<'a> {
    fn parse(words: &[&'a str], valued: &[&str], flags: &[&str]) -> Option<Self> {
        let mut out = Self {
            words: Vec::new(),
            values: Vec::new(),
            flags: Vec::new(),
        };
        let mut rest = words.iter();
        while let Some(&word) = rest.next() {
            if valued.contains(&word) {
                let value = admin::value(rest.next())?;
                if out.values.iter().any(|&(name, _)| name == word) {
                    return None;
                }
                out.values.push((word, value));
            } else if flags.contains(&word) {
                if out.flags.contains(&word) {
                    return None;
                }
                out.flags.push(word);
            } else if word.is_empty() || word.starts_with('-') {
                return None;
            } else {
                out.words.push(word);
            }
        }
        Some(out)
    }

    fn value(&self, name: &str) -> Option<&'a str> {
        self.values
            .iter()
            .find(|&&(found, _)| found == name)
            .map(|&(_, value)| value)
    }

    fn policies(&self) -> Option<Policies> {
        let pin = match self.value("--pin-policy") {
            None => None,
            Some("never") => Some(PinPolicy::Never),
            Some("once") => Some(PinPolicy::Once),
            Some("always") => Some(PinPolicy::Always),
            Some(_) => return None,
        };
        let touch = match self.value("--touch-policy") {
            None => None,
            Some("never") => Some(TouchPolicy::Never),
            Some("always") => Some(TouchPolicy::Always),
            Some("cached") => Some(TouchPolicy::Cached),
            Some(_) => return None,
        };
        Some(Policies { pin, touch })
    }
}

const POLICIES: [&str; 2] = ["--pin-policy", "--touch-policy"];

/// One command line of this module, without the reader.
#[derive(Debug, Clone, Copy)]
pub enum Manage<'a> {
    ChangeManagementKey {
        algorithm: Option<ManagementKeyAlgorithm>,
        generate: bool,
        touch: bool,
    },
    SetRetries {
        pin: u8,
        puk: u8,
    },
    Generate(u8, KeyAlgorithm, Policies),
    Import(u8, &'a str, Policies),
    KeyInfo(u8),
    ExportKey(u8),
    Attest(u8),
    Move(u8, u8),
    DeleteKey(u8),
    ExportCertificate(u8),
    ImportCertificate(u8, &'a str),
    DeleteCertificate(u8),
    /// A self-signed certificate, or with no days a certification request.
    Sign {
        slot: u8,
        public_key: Option<&'a str>,
        subject: &'a str,
        days: Option<u32>,
    },
    ExportObject(objects::Object, Option<&'a str>),
    ImportObject(objects::Object, &'a str),
}

impl<'a> Manage<'a> {
    /// The command the words between `piv <group>` and `--reader` name.
    pub fn parse(group: &str, words: &[&'a str]) -> Option<Self> {
        match group {
            "access" => Self::access(words),
            "keys" => Self::keys(words),
            "certificates" => Self::certificates(words),
            "objects" => Self::objects(words),
            _ => None,
        }
    }

    fn access(words: &[&'a str]) -> Option<Self> {
        let options = Options::parse(words, &["--algorithm"], &["--generate", "--touch"])?;
        match *options.words {
            ["change-management-key"] => Some(Self::ChangeManagementKey {
                algorithm: match options.value("--algorithm") {
                    Some(word) => Some(management_algorithm(word)?),
                    None => None,
                },
                generate: options.flags.contains(&"--generate"),
                touch: options.flags.contains(&"--touch"),
            }),
            ["set-retries", pin, puk] if options.values.is_empty() && options.flags.is_empty() => {
                let tries = |word: &str| word.parse::<u8>().ok().filter(|&tries| tries > 0);
                Some(Self::SetRetries {
                    pin: tries(pin)?,
                    puk: tries(puk)?,
                })
            }
            _ => None,
        }
    }

    fn keys(words: &[&'a str]) -> Option<Self> {
        let (&verb, rest) = words.split_first()?;
        let valued: &[&str] = match verb {
            "generate" => &["--algorithm", "--pin-policy", "--touch-policy"],
            "import" => &POLICIES,
            _ => &[],
        };
        let options = Options::parse(rest, valued, &[])?;
        Some(match (verb, &*options.words) {
            ("generate", &[at]) => Self::Generate(
                slot(at)?,
                key_algorithm(options.value("--algorithm").unwrap_or("rsa2048"))?,
                options.policies()?,
            ),
            ("import", &[at, file]) => Self::Import(slot(at)?, file, options.policies()?),
            ("info", &[at]) => Self::KeyInfo(slot(at)?),
            ("export", &[at]) => Self::ExportKey(slot(at)?),
            ("attest", &[at]) => Self::Attest(slot(at)?),
            ("move", &[from, to]) => Self::Move(slot(from)?, slot(to)?),
            ("delete", &[at]) => Self::DeleteKey(slot(at)?),
            _ => return None,
        })
    }

    fn certificates(words: &[&'a str]) -> Option<Self> {
        let (&verb, rest) = words.split_first()?;
        let valued: &[&str] = match verb {
            "generate" => &["--subject", "--valid-days"],
            "request" => &["--subject"],
            _ => &[],
        };
        let options = Options::parse(rest, valued, &[])?;
        let sign = |at, public_key, days| {
            Some(Self::Sign {
                slot: slot(at)?,
                public_key,
                subject: options.value("--subject")?,
                days,
            })
        };
        let days = || match options.value("--valid-days") {
            None => Some(365),
            Some(word) => word.parse().ok().filter(|days| (1..=36_500).contains(days)),
        };
        match (verb, &*options.words) {
            ("export", &[at]) => Some(Self::ExportCertificate(slot(at)?)),
            ("import", &[at, file]) => Some(Self::ImportCertificate(slot(at)?, file)),
            ("delete", &[at]) => Some(Self::DeleteCertificate(slot(at)?)),
            ("generate", &[at]) => sign(at, None, Some(days()?)),
            ("generate", &[at, file]) => sign(at, Some(file), Some(days()?)),
            ("request", &[at]) => sign(at, None, None),
            ("request", &[at, file]) => sign(at, Some(file), None),
            _ => None,
        }
    }

    fn objects(words: &[&'a str]) -> Option<Self> {
        let options = Options::parse(words, &[], &[])?;
        Some(match *options.words {
            ["export", name] => Self::ExportObject(objects::Object::parse(name)?, None),
            ["export", name, file] => Self::ExportObject(objects::Object::parse(name)?, Some(file)),
            ["import", name, file] => Self::ImportObject(objects::Object::parse(name)?, file),
            _ => return None,
        })
    }

    /// Carry the command out on the card in `reader`.
    pub fn run(self, reader: &str, host: &mut impl Host) -> Result<String, String> {
        match self {
            Self::ChangeManagementKey {
                algorithm,
                generate,
                touch,
            } => mgmt::change_key(algorithm, generate, touch, reader, host),
            Self::SetRetries { pin, puk } => mgmt::set_retries(pin, puk, reader, host),
            Self::Generate(slot, algorithm, policies) => {
                keys::generate(slot, algorithm, policies, reader, host)
            }
            Self::Import(slot, file, policies) => {
                import::import(slot, file, policies, reader, host)
            }
            Self::KeyInfo(slot) => keys::info(slot, reader, host),
            Self::ExportKey(slot) => keys::export(slot, reader, host),
            Self::Attest(slot) => keys::attest(slot, reader, host),
            Self::Move(from, to) => keys::move_key(from, to, reader, host),
            Self::DeleteKey(slot) => keys::delete(slot, reader, host),
            Self::ExportCertificate(slot) => certs::export(slot, reader, host),
            Self::ImportCertificate(slot, file) => certs::import(slot, file, reader, host),
            Self::DeleteCertificate(slot) => certs::delete(slot, reader, host),
            Self::Sign {
                slot,
                public_key,
                subject,
                days,
            } => certs::sign(slot, public_key, subject, days, reader, host),
            Self::ExportObject(object, file) => objects::export(object, file, reader, host),
            Self::ImportObject(object, file) => objects::import(object, file, reader, host),
        }
    }
}

#[cfg(test)]
#[path = "piv_manage_tests.rs"]
mod tests;
