//! The key exchange: the identification strings, the algorithm offer, the
//! Curve25519 Diffie-Hellman and the Ed25519 host key that together settle a
//! shared secret and a session identifier (RFC 4253 section 7, RFC 5656,
//! RFC 8731, RFC 8709).
//!
//! One algorithm is offered on each axis — `curve25519-sha256`,
//! `ssh-ed25519`, `aes256-ctr`, `hmac-sha2-256`, `none` — so there is
//! nothing to negotiate but everything to agree on: the exchange hash covers
//! the identification strings and both `SSH_MSG_KEXINIT` payloads verbatim,
//! so the two ends must hash exactly what crossed the wire.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use ed25519_dalek::SigningKey;
use net::NetError;
use x25519_dalek::StaticSecret;

use crate::key::{self, ED25519, PublicKey};
use crate::packet::Conn;
use crate::{Result, SshRead, SshWrite};

/// The message that opens the key exchange.
pub(crate) const KEXINIT: u8 = 20;
/// The message that switches to the exchanged keys.
const NEWKEYS: u8 = 21;
/// The client's ephemeral public key.
const KEX_ECDH_INIT: u8 = 30;
/// The server's host key, ephemeral public key and signature.
const KEX_ECDH_REPLY: u8 = 31;
/// The message that asks to start a service after the keys are exchanged.
pub const SERVICE_REQUEST: u8 = 5;
/// The message that grants it.
pub const SERVICE_ACCEPT: u8 = 6;
/// `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`, the reason an aborted exchange
/// gives the peer (RFC 4253 section 11.1, RFC 8731 section 3).
const KEY_EXCHANGE_FAILED: u32 = 3;

/// Our identification string, without the trailing carriage return and line
/// feed the exchange adds.
pub const IDENTIFICATION: &str = "SSH-2.0-xmip_1.0";

/// What a completed key exchange leaves behind: the session identifier, which
/// is the first exchange hash, and the two directions' ciphers already set on
/// the connection.
#[derive(Debug)]
pub struct Exchanged {
    /// The session identifier: the exchange hash of the first key exchange,
    /// what a public-key signature is made over.
    pub session_id: Vec<u8>,
    /// The server's host key blob, its signature over the exchange verified:
    /// what a client holds the server to, pinned on first contact (ADR-0019,
    /// amendment 2026-10-28).
    pub host_key: Vec<u8>,
}

/// The `SSH_MSG_KEXINIT` payload: a cookie and the one-name lists this
/// transport offers.
fn kexinit() -> Vec<u8> {
    let cookie: [u8; 16] = codec::random::array();
    let mut writer = Vec::new();
    writer.byte(KEXINIT).bytes(&cookie);
    let offer: [&[&str]; 10] = [
        &["curve25519-sha256"],
        &[ED25519],
        &["aes256-ctr"],
        &["aes256-ctr"],
        &["hmac-sha2-256"],
        &["hmac-sha2-256"],
        &["none"],
        &["none"],
        &[],
        &[],
    ];
    for names in offer {
        writer.name_list(names);
    }
    writer.boolean(false);
    writer.u32_be(0);
    writer
}

/// A fresh ephemeral Curve25519 key pair: the secret and its public 32 bytes.
fn ephemeral() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::from(codec::random::array::<32>());
    let public = x25519_dalek::PublicKey::from(&secret);
    (secret, public.to_bytes())
}

/// The exchange hash of RFC 5656 section 4: the two identifications, the two
/// key-exchange payloads, the host key, the two ephemeral public keys, and
/// the shared secret as an `mpint`.
fn exchange_hash(parts: &HashParts<'_>) -> Vec<u8> {
    let mut data = Vec::new();
    data.string(parts.v_c.as_bytes())
        .string(parts.v_s.as_bytes())
        .string(parts.i_c)
        .string(parts.i_s)
        .string(parts.k_s)
        .string(parts.q_c)
        .string(parts.q_s)
        .bytes(parts.k_mpint);
    codec::digest::sha256(&data).to_vec()
}

/// The pieces the exchange hash is built from.
struct HashParts<'a> {
    v_c: &'a str,
    v_s: &'a str,
    i_c: &'a [u8],
    i_s: &'a [u8],
    k_s: &'a [u8],
    q_c: &'a [u8],
    q_s: &'a [u8],
    k_mpint: &'a [u8],
}

/// The `mpint` encoding of a 32-byte shared secret, used both in the exchange
/// hash and in the key derivation.
fn shared_mpint(shared: &[u8]) -> Vec<u8> {
    let mut writer = Vec::new();
    writer.mpint(shared);
    writer
}

/// The shared secret our ephemeral `secret` and the `whose` ephemeral public
/// key `peer` agree on, as the `mpint` the exchange hash and the key
/// derivation take: both ends' one way to it. Refused in words where `peer`
/// is not 32 bytes, or where the secret is not contributory: all zeros, as a
/// public key of small order makes it whatever our secret is, so known to
/// anyone (RFC 8731 section 3, RFC 7748 section 6.1). Until 2026-12-09 both
/// ends took the secret whatever it was (open problem 379).
fn agree(secret: &StaticSecret, peer: &[u8], whose: &str) -> Result<Vec<u8>> {
    let peer = peer
        .as_array::<32>()
        .ok_or_else(|| NetError::new(format!("a {whose} ephemeral key that is not 32 bytes")))?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(NetError::new(format!(
            "a {whose} ephemeral key of small order, which makes the shared secret all zeros \
             (RFC 8731 section 3)"
        )));
    }
    Ok(shared_mpint(shared.as_bytes()))
}

/// Abort the exchange as RFC 8731 section 3 defines it: the peer told
/// `refusal`'s words in an `SSH_MSG_DISCONNECT` of reason
/// `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`, and `refusal` returned, saying so
/// too where the peer could not be told.
fn abort(conn: &mut Conn, refusal: NetError) -> NetError {
    match conn.disconnect(KEY_EXCHANGE_FAILED, &refusal.message) {
        Ok(()) => refusal,
        Err(unsent) => NetError::new(format!(
            "{}; the peer was not told: {}",
            refusal.message, unsent.message
        )),
    }
}

/// Drive the client's half of the key exchange over `conn`.
///
/// # Errors
/// Where a message was out of order, the server's ephemeral key gave no
/// secret to agree on, which aborts the exchange, the host signature did
/// not verify, or the keys could not be derived.
pub fn client(conn: &mut Conn, v_c: &str, v_s: &str) -> Result<Exchanged> {
    let i_c = kexinit();
    conn.send(&i_c)?;
    let i_s = conn.expect(KEXINIT, "the server's key-exchange offer")?;
    let first = client_keys(conn, v_c, v_s, &i_c, &i_s, None)?;
    conn.client_exchange = Some(Box::new(ClientExchange {
        client: v_c.to_owned(),
        server: v_s.to_owned(),
        session: first.session_id.clone(),
        host: first.host_key.clone(),
    }));
    Ok(first)
}

pub(crate) struct ClientExchange {
    client: String,
    server: String,
    session: Vec<u8>,
    host: Vec<u8>,
}

impl ClientExchange {
    pub(crate) fn refresh(&self, conn: &mut Conn, offer: &[u8]) -> Result<()> {
        let ours = kexinit();
        let mut peer = Cursor::new(offer.get(17..).unwrap_or_default());
        let mut local = Cursor::new(ours.get(17..).unwrap_or_default());
        for _ in 0..8 {
            let names = peer.name_list()?;
            if !local.name_list()?.iter().any(|name| names.contains(name)) {
                return Err(NetError::new("no common SSH rekey algorithm"));
            }
        }
        peer.name_list()?;
        peer.name_list()?;
        if peer.boolean()? {
            return Err(NetError::new("unsupported guessed SSH rekey packet"));
        }
        peer.u32_be()?;
        conn.send(&ours)?;
        client_keys(conn, &self.client, &self.server, &ours, offer, Some(self)).map(drop)
    }
}

fn client_keys(
    conn: &mut Conn,
    v_c: &str,
    v_s: &str,
    i_c: &[u8],
    i_s: &[u8],
    prior: Option<&ClientExchange>,
) -> Result<Exchanged> {
    let (secret, q_c) = ephemeral();
    let mut init = Vec::new();
    init.byte(KEX_ECDH_INIT).string(&q_c);
    conn.send(&init)?;

    let reply = conn.expect(KEX_ECDH_REPLY, "the server's key-exchange reply")?;
    let mut reader = Cursor::new(reply.get(1..).unwrap_or_default());
    let k_s = reader.string()?;
    let q_s = reader.string()?;
    let signature = reader.string()?;

    let k_mpint = agree(&secret, q_s, "server").map_err(|refusal| abort(conn, refusal))?;
    let hash = exchange_hash(&HashParts {
        v_c,
        v_s,
        i_c,
        i_s,
        k_s,
        q_c: &q_c,
        q_s,
        k_mpint: &k_mpint,
    });
    verify_host(k_s, signature, &hash)?;
    if prior.is_some_and(|session| session.host != k_s) {
        return Err(NetError::new("SSH host key changed during rekey"));
    }
    let session_id = prior.map_or(hash.as_slice(), |s| s.session.as_slice());

    conn.send(&[NEWKEYS])?;
    conn.expect(NEWKEYS, "the server's new keys")?;
    let (sending, receiving) = crate::cipher::directions(&k_mpint, &hash, session_id, true)?;
    conn.rekey(sending, receiving);
    Ok(Exchanged {
        session_id: session_id.to_vec(),
        host_key: k_s.to_vec(),
    })
}

/// Drive the server's half of the key exchange over `conn`, signing with
/// `host`.
///
/// # Errors
/// Where a message was out of order, the client's ephemeral key gave no
/// secret to agree on, which aborts the exchange, or the keys could not be
/// derived.
pub fn server(conn: &mut Conn, host: &SigningKey, v_c: &str, v_s: &str) -> Result<Exchanged> {
    server_keys(conn, host, v_c, v_s, None)
}

fn server_keys(
    conn: &mut Conn,
    host: &SigningKey,
    v_c: &str,
    v_s: &str,
    prior: Option<&[u8]>,
) -> Result<Exchanged> {
    let i_s = kexinit();
    conn.send(&i_s)?;
    let i_c = conn.expect(KEXINIT, "the client's key-exchange offer")?;

    let init = conn.expect(KEX_ECDH_INIT, "the client's ephemeral key")?;
    let q_c = Cursor::new(init.get(1..).unwrap_or_default()).string()?;

    let (secret, q_s) = ephemeral();
    let k_mpint = agree(&secret, q_c, "client").map_err(|refusal| abort(conn, refusal))?;
    let k_s = PublicKey::ed25519(&host.verifying_key()).blob().to_vec();
    let hash = exchange_hash(&HashParts {
        v_c,
        v_s,
        i_c: &i_c,
        i_s: &i_s,
        k_s: &k_s,
        q_c,
        q_s: &q_s,
        k_mpint: &k_mpint,
    });
    let signature = key::sign_ed25519(host, &hash);

    let mut reply = Vec::new();
    reply
        .byte(KEX_ECDH_REPLY)
        .string(&k_s)
        .string(&q_s)
        .string(&signature);
    conn.send(&reply)?;

    conn.send(&[NEWKEYS])?;
    conn.expect(NEWKEYS, "the client's new keys")?;
    let (sending, receiving) =
        crate::cipher::directions(&k_mpint, &hash, prior.unwrap_or(&hash), false)?;
    conn.rekey(sending, receiving);
    Ok(Exchanged {
        session_id: prior.unwrap_or(&hash).to_vec(),
        host_key: k_s,
    })
}

/// Verify the host's signature blob over `hash` with the host key blob
/// `k_s`, which must be the `ssh-ed25519` the exchange offered.
fn verify_host(k_s: &[u8], signature: &[u8], hash: &[u8]) -> Result<()> {
    let host = PublicKey::parse(k_s)?;
    if host.algorithm() != ED25519 {
        return Err(NetError::new("a host key that is not ssh-ed25519"));
    }
    host.verify(hash, signature)
}

/// A fresh Ed25519 key from the operating system's random source.
#[must_use]
pub fn fresh_ed25519() -> SigningKey {
    SigningKey::from_bytes(&codec::random::array())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::pair;

    /// Public keys of small order, as the `u`-coordinates libsodium refuses:
    /// zero, of order four; one of order eight; and p - 1, of order two. Each
    /// makes the shared secret all zeros, whatever the other end's secret.
    const SMALL_ORDER: [&str; 3] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    /// The words a peer was told when the other end aborted: the
    /// `SSH_MSG_DISCONNECT` it reads after the messages `before` it.
    fn told(far: &mut Conn, before: &[(u8, &str)]) -> String {
        for &(number, what) in before {
            far.expect(number, what)
                .expect("the message before the abort should arrive");
        }
        far.recv()
            .expect_err("a disconnect should end the read")
            .message
    }

    #[test]
    fn peer_rekeys_twice_without_interrupting_a_channel() {
        let (mut client_side, mut server_side) = pair();
        let peer = std::thread::spawn(move || {
            let host = fresh_ed25519();
            let first = server(&mut server_side, &host, "client", "server").expect("initial");
            for n in 1..=2 {
                let renewed = server_keys(
                    &mut server_side,
                    &host,
                    "client",
                    "server",
                    Some(&first.session_id),
                )
                .expect("renewed");
                assert_eq!(renewed.session_id, first.session_id);
                server_side.send(&[94, n]).expect("send");
                assert_eq!(server_side.recv().expect("answer"), [94, n]);
            }
        });
        client(&mut client_side, "client", "server").expect("session");
        for n in 1..=2 {
            let payload = client_side.recv().expect("after rekey");
            assert_eq!(payload, [94, n]);
            client_side.send(&payload).expect("reply");
        }
        peer.join().expect("server");
    }

    #[test]
    fn the_offer_lists_one_name_on_every_axis() {
        let payload = kexinit();
        assert_eq!(payload[0], KEXINIT);
        // byte, 16-byte cookie, then the first name-list is the kex algorithm.
        let mut reader = Cursor::new(&payload[17..]);
        assert_eq!(
            reader
                .name_list()
                .expect("the key exchange list should read"),
            ["curve25519-sha256"]
        );
        assert_eq!(
            reader.name_list().expect("the host key list should read"),
            [ED25519]
        );
        assert_eq!(
            reader.name_list().expect("the cipher should be keyed"),
            ["aes256-ctr"]
        );
    }

    #[test]
    fn a_host_signature_verifies_and_a_tampered_one_does_not() {
        let host = fresh_ed25519();
        let hash = [0x11u8; 32];
        let blob = key::sign_ed25519(&host, &hash);
        let k_s = PublicKey::ed25519(&host.verifying_key()).blob().to_vec();
        assert!(verify_host(&k_s, &blob, &hash).is_ok());
        let other = [0x22u8; 32];
        assert!(verify_host(&k_s, &blob, &other).is_err());
    }

    #[test]
    fn the_shared_secret_encodes_the_same_mpint_on_both_sides() {
        let (client_secret, client_public) = ephemeral();
        let (server_secret, server_public) = ephemeral();
        let at_client = agree(&client_secret, &server_public, "server")
            .expect("the agreement should be contributory");
        let at_server = agree(&server_secret, &client_public, "client")
            .expect("the agreement should be contributory");
        assert_eq!(at_client, at_server);
    }

    #[test]
    fn a_client_aborts_where_the_server_key_is_of_small_order() {
        let host = fresh_ed25519();
        let k_s = PublicKey::ed25519(&host.verifying_key()).blob().to_vec();
        for point in SMALL_ORDER {
            let q_s = codec::hex::decode(point).expect("a point should read");
            let (mut near, mut far) = pair();
            let mut reply = Vec::new();
            reply
                .byte(KEX_ECDH_REPLY)
                .string(&k_s)
                .string(&q_s)
                .string(b"");
            far.send(&kexinit())
                .expect("the server's offer should be sent");
            far.send(&reply).expect("the server's reply should be sent");

            let Err(refusal) = client(&mut near, IDENTIFICATION, "SSH-2.0-far") else {
                panic!("the client agreed on {point}");
            };
            assert!(
                refusal
                    .message
                    .contains("a server ephemeral key of small order"),
                "{point}: {}",
                refusal.message
            );
            let before = [(KEXINIT, "the offer"), (KEX_ECDH_INIT, "the ephemeral key")];
            let said = told(&mut far, &before);
            assert!(said.contains("reason 3"), "{point}: {said}");
            assert!(said.contains("all zeros"), "{point}: {said}");
        }
    }

    #[test]
    fn a_server_aborts_where_the_client_key_is_of_small_order_and_replies_nothing() {
        let host = fresh_ed25519();
        for point in SMALL_ORDER {
            let q_c = codec::hex::decode(point).expect("a point should read");
            let (mut near, mut far) = pair();
            let mut init = Vec::new();
            init.byte(KEX_ECDH_INIT).string(&q_c);
            far.send(&kexinit())
                .expect("the client's offer should be sent");
            far.send(&init)
                .expect("the client's ephemeral key should be sent");

            let Err(refusal) = server(&mut near, &host, "SSH-2.0-far", IDENTIFICATION) else {
                panic!("the server agreed on {point}");
            };
            assert!(
                refusal
                    .message
                    .contains("a client ephemeral key of small order"),
                "{point}: {}",
                refusal.message
            );
            // The offer, then the abort: no reply, so no signature over a
            // secret anyone knows.
            let said = told(&mut far, &[(KEXINIT, "the offer")]);
            assert!(said.contains("reason 3"), "{point}: {said}");
            assert!(said.contains("all zeros"), "{point}: {said}");
        }
    }

    #[test]
    fn the_exchange_hash_changes_when_any_part_changes() {
        let base = HashParts {
            v_c: "SSH-2.0-a",
            v_s: "SSH-2.0-b",
            i_c: b"ic",
            i_s: b"is",
            k_s: b"ks",
            q_c: b"qc",
            q_s: b"qs",
            k_mpint: b"\x00\x00\x00\x01\x02",
        };
        let one = exchange_hash(&base);
        let changed = HashParts {
            q_s: b"other",
            ..base
        };
        assert_ne!(one, exchange_hash(&changed));
        assert_eq!(one.len(), 32);
    }
}
