//! The derivations and protocols the commands need, put together from `RustCrypto` primitives: the
//! `OATH` authentication key (`yubico:ykoath`), the `OpenPGP` card's `KDF` (`gnupg:openpgp-card`
//! §4.3.2) and the two `PIN/UV` auth protocols (`fido:ctap-2.3§6.5.6`, `§6.5.7`). No primitive is
//! written here.

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The block of `AES`.
const BLOCK: usize = 16;
/// The rounds of `PBKDF2` for the `OATH` key (`ykoath§SET CODE INSTRUCTION`).
const OATH_ROUNDS: u32 = 1000;
/// How often a random number that is no `P-256` private key is drawn again. One draw fails about
/// once in 2^32.
const DRAWS: u8 = 8;

/// A hash for `HMAC` or for the `KDF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// `SHA-1`.
    Sha1,
    /// `SHA-256`.
    Sha256,
    /// `SHA-512`.
    Sha512,
}

/// A source of random bytes: it fills the whole buffer or says why not.
pub type Random<'a> = dyn FnMut(&mut [u8]) -> Result<(), String> + 'a;

/// `HMAC` under `hash` (`RFC 2104`).
pub fn hmac(hash: Hash, key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match hash {
        Hash::Sha1 => mac::<Hmac<Sha1>>(key, message),
        Hash::Sha256 => mac::<Hmac<Sha256>>(key, message),
        Hash::Sha512 => mac::<Hmac<Sha512>>(key, message),
    })
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    // `HMAC` takes a key of any length.
    let Ok(mut mac) = <M as Mac>::new_from_slice(key) else {
        unreachable!("HMAC takes any key length")
    };
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Whether `tag` is the whole `HMAC` of `message`, compared in constant time.
pub fn hmac_matches(hash: Hash, key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let mine = hmac(hash, key, message);
    subtle_eq(&mine, tag)
}

fn subtle_eq(left: &[u8], right: &[u8]) -> bool {
    use p256::elliptic_curve::subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn pbkdf2_sha1(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, out);
}

/// The `OATH` authentication key: the password through 1000 rounds of `PBKDF2`, salted with the name
/// `SELECT` gave, 16 bytes of it. The page names no `PRF`; `HMAC-SHA1`, the default of `RFC 8018`
/// Appendix A.2, is taken.
pub fn oath_key(password: &[u8], name: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut key = Zeroizing::new([0; 16]);
    pbkdf2_sha1(password, name, OATH_ROUNDS, key.as_mut_slice());
    key
}

/// The iterated and salted `S2K` of `RFC 4880` §3.7.1.3, a whole digest long: salt and password,
/// repeated, until `count` octets are hashed, and both once in any case.
pub fn s2k(hash: Hash, count: u32, salt: &[u8], password: &[u8]) -> Zeroizing<Vec<u8>> {
    match hash {
        Hash::Sha1 => s2k_with::<Sha1>(count, salt, password),
        Hash::Sha256 => s2k_with::<Sha256>(count, salt, password),
        Hash::Sha512 => s2k_with::<Sha512>(count, salt, password),
    }
}

fn s2k_with<D: Digest>(count: u32, salt: &[u8], password: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut unit = Zeroizing::new(salt.to_vec());
    unit.extend_from_slice(password);
    let mut digest = D::new();
    let mut left = usize::try_from(count).unwrap_or(usize::MAX).max(unit.len());
    while left > 0 && !unit.is_empty() {
        let part = left.min(unit.len());
        digest.update(&unit[..part]);
        left -= part;
    }
    Zeroizing::new(digest.finalize().to_vec())
}

/// `SHA-256`.
pub fn sha256(data: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(data).into())
}

/// `HKDF-SHA-256` (`RFC 5869`) of 32 bytes.
fn hkdf32(salt: &[u8], input: &[u8], info: &[u8], out: &mut [u8; 32]) {
    let Ok(()) = Hkdf::<Sha256>::new(Some(salt), input).expand(info, out) else {
        unreachable!("32 bytes is within what HKDF gives")
    };
}

/// A `PIN/UV` auth protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// `fido:ctap-2.3§6.5.6`.
    One,
    /// `fido:ctap-2.3§6.5.7`.
    Two,
}

impl Protocol {
    /// Its number on the wire.
    pub const fn number(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    /// `authenticate(key, message)`: `HMAC-SHA-256`, the first 16 bytes of it for protocol one. Only
    /// the first 32 bytes of `key` count for protocol two.
    pub fn authenticate(self, key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
        let key = match self {
            Self::One => key,
            Self::Two => &key[..key.len().min(32)],
        };
        let mut tag = hmac(Hash::Sha256, key, message);
        if self == Self::One {
            tag.truncate(16);
        }
        tag
    }
}

/// The secret shared with an authenticator, split as its protocol does. It is wiped when dropped.
pub struct Shared {
    protocol: Protocol,
    mac_key: Zeroizing<[u8; 32]>,
    aes_key: Zeroizing<[u8; 32]>,
}

impl Shared {
    /// `kdf(Z)`, where `z` is the x coordinate of the shared point.
    fn derive(protocol: Protocol, z: &[u8]) -> Self {
        let mut mac_key = Zeroizing::new([0; 32]);
        let mut aes_key = Zeroizing::new([0; 32]);
        match protocol {
            Protocol::One => {
                mac_key = sha256(z);
                aes_key.copy_from_slice(mac_key.as_slice());
            }
            Protocol::Two => {
                hkdf32(&[0; 32], z, b"CTAP2 HMAC key", &mut mac_key);
                hkdf32(&[0; 32], z, b"CTAP2 AES key", &mut aes_key);
            }
        }
        Self {
            protocol,
            mac_key,
            aes_key,
        }
    }

    /// `authenticate` with this secret.
    pub fn authenticate(&self, message: &[u8]) -> Zeroizing<Vec<u8>> {
        self.protocol.authenticate(self.mac_key.as_slice(), message)
    }

    /// `encrypt`: protocol one uses a zero `IV` and draws nothing; protocol two draws one and puts
    /// it first.
    pub fn encrypt(&self, plaintext: &[u8], random: &mut Random<'_>) -> Result<Vec<u8>, String> {
        if plaintext.len() % BLOCK != 0 {
            return Err("a plaintext that is not whole AES blocks".to_owned());
        }
        let mut iv = [0; BLOCK];
        let mut out = Vec::new();
        if self.protocol == Protocol::Two {
            random(&mut iv)?;
            out.extend(iv);
        }
        let start = out.len();
        out.extend_from_slice(plaintext);
        let mut cipher = cbc::Encryptor::<Aes256>::new((&*self.aes_key).into(), (&iv).into());
        for block in out[start..].chunks_exact_mut(BLOCK) {
            cipher.encrypt_block_mut(block.into());
        }
        Ok(out)
    }

    /// `decrypt`.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut iv = [0; BLOCK];
        let body = match self.protocol {
            Protocol::One => ciphertext,
            Protocol::Two => {
                let (head, body) = ciphertext
                    .split_at_checked(BLOCK)
                    .ok_or("a ciphertext with no IV")?;
                iv.copy_from_slice(head);
                body
            }
        };
        if body.len() % BLOCK != 0 {
            return Err("a ciphertext that is not whole AES blocks".to_owned());
        }
        let mut out = Zeroizing::new(body.to_vec());
        let mut cipher = cbc::Decryptor::<Aes256>::new((&*self.aes_key).into(), (&iv).into());
        for block in out.chunks_exact_mut(BLOCK) {
            cipher.decrypt_block_mut(block.into());
        }
        Ok(out)
    }
}

/// The platform's key-agreement public key and the secret made with it (`encapsulate`).
pub struct Encapsulation {
    /// x of the platform's public point.
    pub x: [u8; 32],
    /// y of the platform's public point.
    pub y: [u8; 32],
    /// The shared secret.
    pub shared: Shared,
}

/// A new platform key, `ECDH` with the authenticator's point, and the secret `protocol` makes of it.
/// A point that is not on the curve is refused.
pub fn encapsulate(
    protocol: Protocol,
    peer_x: &[u8; 32],
    peer_y: &[u8; 32],
    random: &mut Random<'_>,
) -> Result<Encapsulation, String> {
    let mut point = [4; 65];
    point[1..33].copy_from_slice(peer_x);
    point[33..].copy_from_slice(peer_y);
    let peer = PublicKey::from_sec1_bytes(&point)
        .map_err(|_| "the key's public key is not a point of P-256".to_owned())?;
    let mut scalar = Zeroizing::new([0; 32]);
    for _ in 0..DRAWS {
        random(scalar.as_mut_slice())?;
        let Ok(secret) = SecretKey::from_slice(scalar.as_slice()) else {
            continue;
        };
        let public = secret.public_key().to_encoded_point(false);
        let (Some(x), Some(y)) = (public.x(), public.y()) else {
            continue;
        };
        let z = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        return Ok(Encapsulation {
            x: (*x).into(),
            y: (*y).into(),
            shared: Shared::derive(protocol, z.raw_secret_bytes()),
        });
    }
    Err("the random source gave no private key".to_owned())
}

#[cfg(test)]
#[path = "crypto_tests.rs"]
pub(crate) mod tests;
