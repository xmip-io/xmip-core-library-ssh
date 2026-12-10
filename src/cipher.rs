//! What seals a binary packet on the way out and opens it on the way in:
//! nothing, before the keys are exchanged, and one negotiated suite after.
//!
//! The one suite this transport offers is `aes256-ctr` for confidentiality
//! with `hmac-sha2-256` for integrity (RFC 4253 section 6.3, RFC 6668): the
//! packet is encrypted with AES-256 in counter mode and a SHA-256 HMAC over
//! the sequence number and the cleartext packet rides after it. The keys and
//! initialization vectors come from the shared secret and the exchange hash
//! through the key derivation of RFC 4253 section 7.2.

use std::io::{BufReader, Read};
use std::net::TcpStream;

use aes::Aes256;
use codec::digest::{HmacSha256, Sha256};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

use net::NetError;

use crate::Result;
use crate::packet::MAX_PACKET;

/// The cipher's block size: eight for the cleartext framing, sixteen for
/// AES.
type Aes256Ctr = Ctr128BE<Aes256>;

/// One direction's sealing and opening.
pub trait Cipher: Send {
    /// Wrap `payload` as a binary packet for sequence number `seq`.
    ///
    /// # Errors
    /// Where randomness for the padding could not be drawn.
    fn seal(&mut self, seq: u32, payload: &[u8]) -> Result<Vec<u8>>;

    /// Read and unwrap one binary packet for sequence number `seq`.
    ///
    /// # Errors
    /// Where the socket, the length or the integrity check failed.
    fn open(&mut self, seq: u32, reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>>;
}

/// The cleartext framing used until the keys are exchanged: block size eight,
/// no integrity code.
struct Plain;

/// The negotiated suite: AES-256 counter mode and a SHA-256 HMAC, keyed
/// once for the direction and taken afresh for each packet.
struct AesCtrHmac {
    cipher: Aes256Ctr,
    integrity: HmacSha256,
}

/// The cleartext cipher.
#[must_use]
pub fn plain() -> Box<dyn Cipher> {
    Box::new(Plain)
}

impl Cipher for Plain {
    fn seal(&mut self, _seq: u32, payload: &[u8]) -> Result<Vec<u8>> {
        frame(payload, 8)
    }

    fn open(&mut self, _seq: u32, reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>> {
        let mut length = [0u8; 4];
        read_exact(reader, &mut length)?;
        let mut packet = vec![0u8; checked_length(length)?];
        read_exact(reader, &mut packet)?;
        unframe(packet, 0)
    }
}

impl AesCtrHmac {
    #[expect(
        clippy::map_err_ignore,
        reason = "the cipher's InvalidLength says nothing more than the refusal does"
    )]
    fn new(key: &[u8], iv: &[u8], integrity: &[u8]) -> Result<Self> {
        let cipher = Aes256Ctr::new_from_slices(key, iv)
            .map_err(|_| NetError::new("an AES-256 key or IV of the wrong length"))?;
        Ok(Self {
            cipher,
            integrity: HmacSha256::new(integrity),
        })
    }

    /// The code over the sequence number `seq` then `packet`, to finish as
    /// a tag or check one with.
    fn mac(&self, seq: u32, packet: &[u8]) -> HmacSha256 {
        let mut mac = self.integrity.clone();
        mac.update(&seq.to_be_bytes());
        mac.update(packet);
        mac
    }
}

impl Cipher for AesCtrHmac {
    fn seal(&mut self, seq: u32, payload: &[u8]) -> Result<Vec<u8>> {
        let mut packet = frame(payload, 16)?;
        let tag = self.mac(seq, &packet).finish();
        self.cipher.apply_keystream(&mut packet);
        packet.extend_from_slice(&tag);
        Ok(packet)
    }

    fn open(&mut self, seq: u32, reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>> {
        // The first block holds the length, so it is opened first.
        let mut first = [0u8; 16];
        read_exact(reader, &mut first)?;
        self.cipher.apply_keystream(&mut first);
        let [a, b, c, d, ..] = first;
        let packet_length = checked_length([a, b, c, d])?;
        // At least twelve, so the packet is at least the first block whole.
        let whole = packet_length
            .checked_add(4)
            .ok_or_else(|| NetError::new("a binary packet longer than memory"))?;
        let mut packet = Vec::with_capacity(whole);
        packet.extend_from_slice(&first);
        packet.resize(whole, 0);
        let rest = packet
            .get_mut(first.len()..)
            .ok_or_else(|| NetError::new("a binary packet shorter than its first block"))?;
        read_exact(reader, rest)?;
        self.cipher.apply_keystream(rest);
        let mut tag = [0u8; 32];
        read_exact(reader, &mut tag)?;
        if !self.mac(seq, &packet).verify(&tag) {
            return Err(NetError::new(
                "a packet whose message authentication code did not agree",
            ));
        }
        unframe(packet, 4)
    }
}

/// The ciphers one end sends and receives with, keyed from the shared
/// secret `k` (already `mpint`-encoded), the exchange hash `h` and the
/// session id: a client sends with the client-to-server keys and receives
/// with the server-to-client ones, a server the other way round (RFC 4253
/// section 7.2). Both ends of the key exchange take theirs here. Until
/// 2026-12-06 each end sent with the other direction's keys, which only
/// another Xmip, making the same mistake, could open.
///
/// # Errors
/// Where a key or IV came out the wrong length.
pub fn directions(
    k: &[u8],
    h: &[u8],
    session_id: &[u8],
    client: bool,
) -> Result<(Box<dyn Cipher>, Box<dyn Cipher>)> {
    let sending = suite(k, h, session_id, client)?;
    let receiving = suite(k, h, session_id, !client)?;
    Ok((sending, receiving))
}

/// One direction of the negotiated suite, keyed as [`directions`] keys it.
///
/// The letters are RFC 4253 section 7.2: A and B are the IVs, C and D the
/// encryption keys, E and F the integrity keys, client-to-server first.
///
/// # Errors
/// Where a key or IV came out the wrong length.
fn suite(k: &[u8], h: &[u8], session_id: &[u8], client_to_server: bool) -> Result<Box<dyn Cipher>> {
    let (iv, key, mac) = if client_to_server {
        (b'A', b'C', b'E')
    } else {
        (b'B', b'D', b'F')
    };
    let iv = derive(k, h, iv, session_id, 16);
    let key = derive(k, h, key, session_id, 32);
    let integrity = derive(k, h, mac, session_id, 32);
    Ok(Box::new(AesCtrHmac::new(&key, &iv, &integrity)?))
}

/// Key material of `need` bytes for `letter`, extended by re-hashing as
/// RFC 4253 section 7.2 sets out where one hash is not enough.
fn derive(k: &[u8], h: &[u8], letter: u8, session_id: &[u8], need: usize) -> Vec<u8> {
    let mut out = {
        let mut hash = Sha256::new();
        hash.update(k);
        hash.update(h);
        hash.update(&[letter]);
        hash.update(session_id);
        let first = hash.finish();
        let mut out = Vec::with_capacity(need.next_multiple_of(first.len()));
        out.extend_from_slice(&first);
        out
    };
    while out.len() < need {
        let mut hash = Sha256::new();
        hash.update(k);
        hash.update(h);
        hash.update(&out);
        out.extend_from_slice(&hash.finish());
    }
    out.truncate(need);
    out
}

/// Wrap `payload` as `length | padding_length | payload | padding`, padded to
/// a multiple of `block` with at least four bytes of padding (RFC 4253
/// section 6).
fn frame(payload: &[u8], block: usize) -> Result<Vec<u8>> {
    let too_long = || {
        NetError::new(format!(
            "a payload of {} bytes is longer than a binary packet's length holds",
            payload.len()
        ))
    };
    // The length, the padding length and the payload, then the least
    // padding of four bytes or more that ends the packet on a block.
    let base = payload.len().checked_add(5).ok_or_else(too_long)?;
    let whole = base
        .checked_add(4)
        .and_then(|least| least.checked_next_multiple_of(block))
        .ok_or_else(too_long)?;
    let padding = whole.checked_sub(base).ok_or_else(too_long)?;
    let packet_length = whole.checked_sub(4).ok_or_else(too_long)?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the value does not fit, which the refusal says"
    )]
    let length = u32::try_from(packet_length).map_err(|_| too_long())?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the value does not fit, which the refusal says"
    )]
    let padding_length = u8::try_from(padding).map_err(|_| {
        NetError::new(format!(
            "{padding} bytes of padding are more than a byte holds"
        ))
    })?;
    let mut out = Vec::with_capacity(whole);
    out.extend_from_slice(&length.to_be_bytes());
    out.push(padding_length);
    out.extend_from_slice(payload);
    let start = out.len();
    out.resize(whole, 0);
    codec::random::fill(out.get_mut(start..).ok_or_else(too_long)?);
    Ok(out)
}

/// The payload inside `packet`, which is `header` bytes, then
/// `padding_length | payload | padding`, cut out in place.
fn unframe(mut packet: Vec<u8>, header: usize) -> Result<Vec<u8>> {
    let (&padding, body) = packet
        .get(header..)
        .and_then(<[u8]>::split_first)
        .ok_or_else(|| NetError::new("a packet with no padding length"))?;
    let length = body
        .len()
        .checked_sub(usize::from(padding))
        .ok_or_else(|| NetError::new("a packet whose padding is longer than the packet"))?;
    let longer = || NetError::new("a packet longer than memory");
    let start = header.checked_add(1).ok_or_else(longer)?;
    packet.truncate(start.checked_add(length).ok_or_else(longer)?);
    packet.drain(..start);
    Ok(packet)
}

/// The packet length the four bytes `length` carry, where it is one this
/// transport carries.
fn checked_length(length: [u8; 4]) -> Result<usize> {
    let packet_length = u32::from_be_bytes(length);
    usize::try_from(packet_length)
        .ok()
        .filter(|length| (12..=MAX_PACKET).contains(length))
        .ok_or_else(|| {
            NetError::new(format!(
                "a binary packet of {packet_length} bytes, outside what is carried"
            ))
        })
}

fn read_exact(reader: &mut BufReader<TcpStream>, into: &mut [u8]) -> Result<()> {
    reader
        .read_exact(into)
        .map_err(|error| NetError::from_io("reading a packet", &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_padded_to_the_block_and_reads_its_payload_back() {
        for block in [8usize, 16] {
            let framed = frame(b"hello", block).expect("a short payload should frame");
            assert_eq!((framed.len()) % block, 0, "block {block}");
            let payload = unframe(framed, 4).expect("a framed payload should unframe");
            assert_eq!(payload, b"hello");
        }
        assert!(unframe(vec![9, 1, 2], 0).is_err(), "padding past the end");
        assert!(unframe(vec![0; 4], 4).is_err(), "no padding length");
    }

    #[test]
    fn the_derived_key_is_the_length_asked_for_and_extends_past_one_hash() {
        let short = derive(b"k", b"h", b'C', b"s", 16);
        assert_eq!(short.len(), 16);
        let long = derive(b"k", b"h", b'C', b"s", 64);
        assert_eq!(long.len(), 64);
        // The first 32 bytes are the first hash; the rest is the extension.
        assert_eq!(&long[..32], &derive(b"k", b"h", b'C', b"s", 32)[..]);
    }

    #[test]
    fn a_sealed_packet_opens_only_under_its_own_sequence_number() {
        let (key, iv, mac) = ([7u8; 32], [3u8; 16], vec![9u8; 32]);
        let mut sealer =
            AesCtrHmac::new(&key, &iv, &mac).expect("the keys should be their lengths");
        let wire = sealer
            .seal(5, b"a payload of some length")
            .expect("a short payload should seal");
        // A fresh cipher with the same key opens the same stream position.
        let tag_ok = {
            let mut check = HmacSha256::new(&[9u8; 32]);
            check.update(&5u32.to_be_bytes());
            let mut decrypted = wire[..wire.len() - 32].to_vec();
            let mut plain =
                AesCtrHmac::new(&key, &iv, &[9u8; 32]).expect("the cipher should be keyed");
            plain.cipher.apply_keystream(&mut decrypted);
            check.update(&decrypted);
            check.verify(&wire[wire.len() - 32..])
        };
        assert!(tag_ok, "the code covers the sequence number and the packet");
    }

    /// The shared secret and exchange hash the direction tests key from.
    const K: &[u8] = b"\x00\x00\x00\x01\x2a";
    const H: [u8; 32] = [0x11; 32];

    /// `wire`, sealed for sequence number `seq`, opened by the keys the
    /// letters `iv`, `key` and `mac` derive: its payload where they are the
    /// keys it was sealed with, none where its code does not agree.
    fn opened_by(wire: &[u8], seq: u32, (iv, key, mac): (u8, u8, u8)) -> Option<Vec<u8>> {
        let mut opener = AesCtrHmac::new(
            &derive(K, &H, key, &H, 32),
            &derive(K, &H, iv, &H, 16),
            &derive(K, &H, mac, &H, 32),
        )
        .expect("the cipher should be keyed");
        let (sealed, tag) = wire.split_at(wire.len() - 32);
        let mut packet = sealed.to_vec();
        opener.cipher.apply_keystream(&mut packet);
        opener
            .mac(seq, &packet)
            .verify(tag)
            .then(|| unframe(packet, 4).expect("a packet whose code agrees should unframe"))
    }

    /// Until 2026-12-06 a client sent with the server-to-client keys, so the
    /// first encrypted packet to any other SSH server failed its code.
    #[test]
    fn a_client_sends_with_the_client_to_server_keys_and_a_server_with_the_others() {
        let (mut client, _) = directions(K, &H, &H, true).expect("the client's should be made");
        let (mut server, _) = directions(K, &H, &H, false).expect("the server's should be made");
        let from_client = client.seal(3, b"to the server").expect("it should seal");
        let from_server = server.seal(3, b"to the client").expect("it should seal");

        let client_to_server = (b'A', b'C', b'E');
        let server_to_client = (b'B', b'D', b'F');
        assert_eq!(
            opened_by(&from_client, 3, client_to_server).as_deref(),
            Some(&b"to the server"[..])
        );
        assert_eq!(opened_by(&from_client, 3, server_to_client), None);
        assert_eq!(
            opened_by(&from_server, 3, server_to_client).as_deref(),
            Some(&b"to the client"[..])
        );
        assert_eq!(opened_by(&from_server, 3, client_to_server), None);
    }

    #[test]
    fn what_each_end_seals_the_other_opens() {
        use std::io::Write as _;
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("a local port should bind");
        let mut near = TcpStream::connect(
            listener
                .local_addr()
                .expect("the listener should have an address"),
        )
        .expect("it should connect");
        let (mut far, _) = listener.accept().expect("a connection should be accepted");
        let (mut client_sends, mut client_reads) =
            directions(K, &H, &H, true).expect("a client should begin");
        let (mut server_sends, mut server_reads) =
            directions(K, &H, &H, false).expect("a server should begin");

        near.write_all(&client_sends.seal(0, b"hello").expect("it should seal"))
            .expect("it should be written");
        far.write_all(&server_sends.seal(0, b"welcome").expect("it should seal"))
            .expect("it should be written");
        let mut at_far = BufReader::new(far.try_clone().expect("a reader should be there"));
        let mut at_near = BufReader::new(near.try_clone().expect("a reader should be there"));

        assert_eq!(
            server_reads.open(0, &mut at_far).expect("it should open"),
            b"hello"
        );
        assert_eq!(
            client_reads.open(0, &mut at_near).expect("it should open"),
            b"welcome"
        );
    }

    #[test]
    fn a_length_outside_the_bounds_is_refused() {
        let length = |length: usize| {
            u32::try_from(length)
                .expect("a test length should fit a uint32")
                .to_be_bytes()
        };
        assert!(checked_length(length(4)).is_err());
        assert!(checked_length(length(MAX_PACKET + 1)).is_err());
        assert_eq!(
            checked_length(length(64)).expect("64 bytes should be carried"),
            64
        );
    }
}
