//! A private key as `ssh-keygen` writes it, and one drawn for a test: what
//! a `key` secret holds, made here for the tests of what reads and presents
//! one. Never in a production build (ADR-0044).

use rsa::traits::{PrivateKeyParts, PublicKeyParts};

use super::{LABEL, MAGIC, PrivateKey, Signing};
use crate::SshWrite;
use crate::key::{ECDSA_P256, ED25519, RSA};

impl PrivateKey {
    /// A key of `key_type` — [`ED25519`], [`ECDSA_P256`] or [`RSA`], of
    /// 2048 bits — drawn from the operating system's random source, never
    /// one written down.
    ///
    /// # Panics
    ///
    /// Where `key_type` is none of the three, or RSA draws no key: a
    /// test's own mistake.
    #[must_use]
    #[expect(
        clippy::expect_used,
        clippy::panic,
        reason = "a test's own mistake, under # Panics: never in a production build"
    )]
    pub fn drawn(key_type: &str) -> Self {
        match key_type {
            ED25519 => Self::ed25519(ed25519_dalek::SigningKey::from_bytes(
                &codec::random::array(),
            )),
            // A scalar of nistp256 is below its order: drawn again where
            // one is not, once in four billion.
            ECDSA_P256 => loop {
                let drawn = codec::random::array::<32>();
                if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&drawn) {
                    break Self::p256(key);
                }
            },
            RSA => Self::rsa(
                rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048)
                    .expect("an RSA key should be drawn"),
            ),
            other => panic!("no key of the type '{other}' is drawn here"),
        }
    }

    /// The key as `ssh-keygen` writes it, unencrypted: what a `key` secret
    /// holds, and what [`PrivateKey::read`] reads.
    ///
    /// # Panics
    ///
    /// Where an RSA key has no CRT coefficient, which a key of two primes
    /// always has.
    #[must_use]
    pub fn written(&self) -> String {
        self.written_as("none", (0x05ec_07e7, 0x05ec_07e7))
    }

    /// The key under `cipher`, with the two check words given.
    pub(super) fn written_as(&self, cipher: &str, check: (u32, u32)) -> String {
        let mut private = Vec::new();
        private.extend(check.0.to_be_bytes());
        private.extend(check.1.to_be_bytes());
        self.private_section(&mut private);
        private.string(b"");
        // Padded to the cipher's block, eight for none: 1, 2, 3 and on.
        for pad in 1..=8u8 {
            if private.len() % 8 == 0 {
                break;
            }
            private.push(pad);
        }
        let mut whole = MAGIC.to_vec();
        whole.string(cipher.as_bytes()).string(b"none").string(b"");
        whole.extend(1u32.to_be_bytes());
        whole.string(self.public.blob()).string(&private);
        private.fill(0);
        let armored = codec::pem::encode_wrapped(LABEL, &whole, 70);
        whole.fill(0);
        armored
    }

    /// The key's part of the private section (OpenSSH's PROTOCOL.key): its
    /// type, then Ed25519's public key, the seed and the public key again;
    /// ECDSA's curve, point and scalar; RSA's `n`, `e`, `d`, CRT
    /// coefficient, `p` and `q`.
    #[expect(
        clippy::expect_used,
        clippy::panic,
        reason = "an RSA key of two primes has both and their coefficient, under `written`'s \
                  # Panics"
    )]
    fn private_section(&self, out: &mut Vec<u8>) {
        match &self.signing {
            Signing::Ed25519(key) => {
                let public = key.verifying_key();
                let mut pair = key.to_bytes().to_vec();
                pair.extend(public.as_bytes());
                out.string(ED25519.as_bytes())
                    .string(public.as_bytes())
                    .string(&pair);
                pair.fill(0);
            }
            Signing::P256(key) => {
                let point = p256::ecdsa::VerifyingKey::from(key).to_sec1_point(false);
                let mut scalar = key.to_bytes().to_vec();
                out.string(ECDSA_P256.as_bytes())
                    .string(b"nistp256")
                    .string(point.as_bytes())
                    .mpint(&scalar);
                scalar.fill(0);
            }
            Signing::Rsa(key) => {
                out.string(RSA.as_bytes());
                let key: &rsa::PrivateKey = (**key).as_ref();
                let coefficient = key
                    .crt_coefficient()
                    .expect("a key of two primes should have its coefficient");
                let primes = key.primes();
                let (Some(first), Some(second)) = (primes.first(), primes.get(1)) else {
                    panic!("a key of two primes should have both");
                };
                out.mpint(&key.n_bytes()).mpint(&key.e_bytes());
                for integer in [key.d(), &coefficient, &**first, &**second] {
                    out.mpint(&integer.to_be_bytes_trimmed_vartime());
                }
            }
        }
    }
}
