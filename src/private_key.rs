//! A private key as OpenSSH keeps it: the `openssh-key-v1` form
//! `ssh-keygen` writes, PEM-armored as `OPENSSH PRIVATE KEY` (OpenSSH's
//! PROTOCOL.key), and the signatures it makes. What a Location's or a
//! Party's `key` secret holds for SSH (ADR-0019, amendment 2026-10-29).
//!
//! Read here, once, for every end of SSH in the estate that signs as a
//! user: the ssh-key presenter, which presents it outward (ADR-0019 clause
//! 3, amendment 2026-12-04). Three key types, the three [`crate::key`]
//! verifies: Ed25519 (RFC 8709), ECDSA on nistp256 (RFC 5656), and RSA,
//! which signs under `rsa-sha2-256` alone (RFC 8332), never SHA-1.
//! Unencrypted: an encrypted key's passphrase would be a second secret, and
//! is refused in words. The public key the form carries beside the private
//! one must be the private one's, so a key whose halves disagree is
//! refused before it signs anything.

use codec::CodecError;
use codec::cursor::Cursor;
use net::NetError;
use rsa::sha2::Sha256;

use crate::key::{self, ECDSA_P256, ED25519, PublicKey, RSA, RSA_SHA256};
use crate::{SshRead, SshWrite};

#[cfg(any(test, feature = "test-support"))]
mod written;

/// What a key opens with, before its cipher.
const MAGIC: &[u8] = b"openssh-key-v1\0";
/// The armor's label.
const LABEL: &str = "OPENSSH PRIVATE KEY";

/// The private half of each key type, as it signs.
#[derive(Clone)]
enum Signing {
    Ed25519(ed25519_dalek::SigningKey),
    P256(p256::ecdsa::SigningKey),
    Rsa(Box<rsa::pkcs1v15::SigningKey<Sha256>>),
}

/// A private key that signs as a user, with its public half as it travels.
#[derive(Clone)]
pub struct PrivateKey {
    public: PublicKey,
    signing: Signing,
}

impl PrivateKey {
    /// The key `pem` holds, OpenSSH's own form.
    ///
    /// # Errors
    ///
    /// In words that never repeat the key, where `pem` is not one
    /// unencrypted key of the three types in that form, its two check words
    /// differ — a key opened under the wrong passphrase — or the public key
    /// beside it is not its own.
    #[expect(
        clippy::map_err_ignore,
        reason = "the words never repeat the key, so the reader's error on the armor is left out"
    )]
    pub fn read(pem: &str) -> Result<Self, NetError> {
        let mut bytes = codec::pem::decode(LABEL, pem)
            .map_err(|_| refused("its armor is not base64"))?
            .into_iter()
            .next()
            .filter(|bytes| !bytes.is_empty())
            .ok_or_else(|| {
                refused(&format!(
                    "it is no '{LABEL}' block, which ssh-keygen writes"
                ))
            })?;
        let read = unarmored(&bytes);
        bytes.fill(0);
        read
    }

    /// An Ed25519 key.
    #[must_use]
    pub fn ed25519(key: ed25519_dalek::SigningKey) -> Self {
        Self {
            public: PublicKey::ed25519(&key.verifying_key()),
            signing: Signing::Ed25519(key),
        }
    }

    /// An ECDSA key on nistp256.
    #[must_use]
    pub fn p256(key: p256::ecdsa::SigningKey) -> Self {
        Self {
            public: PublicKey::p256(p256::ecdsa::VerifyingKey::from(&key)),
            signing: Signing::P256(key),
        }
    }

    /// An RSA key, which signs under `rsa-sha2-256`.
    #[must_use]
    pub fn rsa(key: rsa::PrivateKey) -> Self {
        Self {
            public: PublicKey::rsa(key.to_public_key()),
            signing: Signing::Rsa(Box::new(rsa::pkcs1v15::SigningKey::new(key))),
        }
    }

    /// Its public half, as a server holds it.
    #[must_use]
    pub const fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The signature algorithm it signs under: its key type's, and
    /// `rsa-sha2-256` for an RSA key.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match &self.signing {
            Signing::Ed25519(_) => ED25519,
            Signing::P256(_) => ECDSA_P256,
            Signing::Rsa(_) => RSA_SHA256,
        }
    }

    /// What it offers before it signs in a public key authentication: its
    /// signature algorithm, then its public key blob, two strings as the
    /// request lays them out (RFC 4252 section 7) — what a
    /// [`crate::userauth::Signer`] offers.
    #[must_use]
    pub fn offer(&self) -> Vec<u8> {
        let mut offer = Vec::new();
        offer
            .string(self.algorithm().as_bytes())
            .string(self.public.blob());
        offer
    }

    /// The signature blob it makes over `data`, under
    /// [`PrivateKey::algorithm`].
    #[must_use]
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match &self.signing {
            Signing::Ed25519(key) => key::sign_ed25519(key, data),
            Signing::P256(key) => key::sign_p256(key, data),
            Signing::Rsa(key) => key::sign_rsa_sha256(key, data),
        }
    }
}

/// Its public half and its algorithm alone: never the key.
impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm())
            .field("public", &format_args!("{}", self.public.fingerprint()))
            .finish_non_exhaustive()
    }
}

/// A refusal of the key, saying why and never what it holds.
fn refused(why: &str) -> NetError {
    NetError::new(format!("the SSH private key is refused: {why}"))
}

/// A refusal of a key whose bytes end or run short where its form has more.
fn malformed(_: CodecError) -> NetError {
    refused("it is malformed")
}

/// The key the armor's bytes hold.
fn unarmored(bytes: &[u8]) -> Result<PrivateKey, NetError> {
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| refused("it is not openssh-key-v1"))?;
    let mut outer = Cursor::new(rest);
    let (cipher, kdf) = (
        outer.text().map_err(malformed)?,
        outer.text().map_err(malformed)?,
    );
    let _options = outer.string().map_err(malformed)?;
    if cipher != "none" || kdf != "none" {
        return Err(refused(
            "it is encrypted with a passphrase; a key secret is set unencrypted",
        ));
    }
    if outer.u32_be().map_err(malformed)? != 1 {
        return Err(refused("it holds more than one key"));
    }
    let public = outer.string().map_err(malformed)?;
    let mut private = Cursor::new(outer.string().map_err(malformed)?);
    let (check, again) = (
        private.u32_be().map_err(malformed)?,
        private.u32_be().map_err(malformed)?,
    );
    if check != again {
        return Err(refused("its check words differ"));
    }
    let key = match private.text().map_err(malformed)? {
        ED25519 => ed25519(&mut private)?,
        ECDSA_P256 => p256(&mut private)?,
        RSA => rsa(&mut private)?,
        other => {
            return Err(refused(&format!(
                "it is {other}; {ED25519}, {ECDSA_P256} and {RSA} are read here"
            )));
        }
    };
    let _comment = private.string().map_err(malformed)?;
    // Padded to the cipher's block, eight for none: 1, 2, 3 and on.
    if !private
        .take_rest()
        .iter()
        .zip(1u8..)
        .all(|(at, n)| *at == n)
    {
        return Err(refused("its padding is not 1, 2, 3 and on"));
    }
    if key.public.blob() != public {
        return Err(refused("the public key beside it is not its own"));
    }
    Ok(key)
}

/// An Ed25519 key's private section: its public key, then the seed and
/// the public key again.
fn ed25519(private: &mut Cursor<'_>) -> Result<PrivateKey, NetError> {
    let public = private.string().map_err(malformed)?;
    let pair = private.string().map_err(malformed)?;
    let (seed, again) = pair
        .split_first_chunk::<32>()
        .ok_or_else(|| refused("its Ed25519 key is short"))?;
    let signing = ed25519_dalek::SigningKey::from_bytes(seed);
    let derived = signing.verifying_key();
    if derived.as_bytes().as_slice() != public || again != public {
        return Err(refused("its Ed25519 halves disagree"));
    }
    Ok(PrivateKey::ed25519(signing))
}

/// An ECDSA key's private section: the curve, its point, then its scalar.
#[expect(
    clippy::map_err_ignore,
    reason = "p256's Error is opaque and says nothing more than the refusal does"
)]
fn p256(private: &mut Cursor<'_>) -> Result<PrivateKey, NetError> {
    let curve = private.text().map_err(malformed)?;
    if curve != "nistp256" {
        return Err(refused(&format!(
            "its curve is {curve}; nistp256 is read here"
        )));
    }
    let point = private.string().map_err(malformed)?;
    let scalar = key::padded::<32>(private.mpint().map_err(malformed)?)
        .ok_or_else(|| refused("its ECDSA scalar is wider than nistp256's"))?;
    let signing = p256::ecdsa::SigningKey::from_slice(&scalar)
        .map_err(|_| refused("its ECDSA scalar is not one of nistp256"))?;
    let derived = p256::ecdsa::VerifyingKey::from(&signing).to_sec1_point(false);
    if derived.as_bytes() != point {
        return Err(refused("its ECDSA halves disagree"));
    }
    Ok(PrivateKey::p256(signing))
}

/// An RSA key's private section: `n`, `e`, `d`, the CRT coefficient, then
/// the primes `p` and `q`, each an integer; the coefficient is derived
/// again rather than taken.
#[expect(
    clippy::map_err_ignore,
    reason = "the words never say more of the key than that its integers are not one key"
)]
fn rsa(private: &mut Cursor<'_>) -> Result<PrivateKey, NetError> {
    let mut integers = [&[][..]; 6];
    for integer in &mut integers {
        *integer = private.mpint().map_err(malformed)?;
    }
    let [modulus, exponent, private, _coefficient, first, second] = integers;
    let unusable = || refused("its RSA integers are not one key");
    if integers.iter().any(|integer| integer.is_empty()) {
        return Err(unusable());
    }
    // Each integer as wide as the modulus, the exponent as its own bytes:
    // how rsa reads a PKCS #1 key.
    let width = |integer: &[u8]| {
        integer
            .len()
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or_else(unusable)
    };
    let (bits, exponent_bits) = (width(modulus)?, width(exponent)?);
    let uint = |integer: &[u8], bits: u32| {
        rsa::BoxedUint::from_be_slice(integer, bits).map_err(|_| unusable())
    };
    rsa::PrivateKey::from_components(
        uint(modulus, bits)?,
        uint(exponent, exponent_bits)?,
        uint(private, bits)?,
        vec![uint(first, bits)?, uint(second, bits)?],
    )
    .map(PrivateKey::rsa)
    .map_err(|_| unusable())
}

#[cfg(test)]
mod tests;
