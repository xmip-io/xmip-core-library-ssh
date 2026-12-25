//! The binary packet protocol: the framing that wraps a payload for the
//! transport (RFC 4253 section 6). A message is laid out in a `Vec<u8>`
//! with codec's `ByteWriter` and this crate's [`crate::SshWrite`], and
//! taken apart with codec's `Cursor` and [`crate::SshRead`]; a [`Conn`] carries it
//! over a connection, in the clear before the keys are exchanged and under
//! a [`Cipher`] after.
//!
//! **What any peer may send at any time is dealt with here, once** (RFC
//! 4253 section 11, RFC 4252 section 5.4, RFC 4254 section 4): an
//! `SSH_MSG_IGNORE`, an `SSH_MSG_DEBUG` and a user authentication banner
//! are passed over, a global request is turned down — answered where it
//! asks for an answer, as `OpenSSH`'s `hostkeys-00@openssh.com` after a
//! login does not and its keepalive does — and a disconnect or a message
//! the peer did not implement ends the conversation in words. Every reader
//! above, the key exchange, user authentication and the channel, takes
//! messages through [`Conn::recv`] and so never sees them. Until 2026-12-06
//! each was taken for the message the reader waited for, and refused.

use std::io::{BufReader, Write};
use std::net::TcpStream;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::NetError;

use crate::cipher::Cipher;
use crate::{Result, SshRead, SshWrite};

/// The largest binary packet accepted, so a bad length cannot ask for a
/// gigabyte. Channel data is chunked well under this.
pub const MAX_PACKET: usize = 262_144;

/// The peer ends the connection (RFC 4253 section 11.1).
const DISCONNECT: u8 = 1;
/// Nothing, to be passed over (section 11.2).
const IGNORE: u8 = 2;
/// The peer did not implement a message this end sent (section 11.4).
const UNIMPLEMENTED: u8 = 3;
/// A note for a person debugging, to be passed over (section 11.3).
const DEBUG: u8 = 4;
/// Text a server shows before a login is admitted (RFC 4252 section 5.4).
const USERAUTH_BANNER: u8 = 53;
/// A request for the whole connection (RFC 4254 section 4).
const GLOBAL_REQUEST: u8 = 80;
/// Its refusal.
const REQUEST_FAILURE: u8 = 82;

/// The most of a peer's own words a refusal quotes.
const QUOTED: usize = 120;

/// A connection carrying binary packets, its two directions counted so the
/// message authentication code covers the sequence number (RFC 4253
/// section 6.4).
pub struct Conn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    tx: Box<dyn Cipher>,
    rx: Box<dyn Cipher>,
    tx_seq: u32,
    rx_seq: u32,
    pub(crate) client_exchange: Option<Box<crate::kex::ClientExchange>>,
}

/// Not the ciphers, which hold the session's keys.
impl core::fmt::Debug for Conn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Conn")
            .field("peer", &self.writer.peer_addr().ok())
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .finish_non_exhaustive()
    }
}

impl Conn {
    /// A connection over `stream`, in the clear until [`Conn::rekey`].
    ///
    /// # Errors
    /// Where the stream could not be split.
    pub fn new(stream: TcpStream) -> Result<Self> {
        let writer = stream
            .try_clone()
            .map_err(|error| NetError::from_io("cloning the connection", &error))?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            tx: crate::cipher::plain(),
            rx: crate::cipher::plain(),
            tx_seq: 0,
            rx_seq: 0,
            client_exchange: None,
        })
    }

    /// Send our identification string and read the peer's, skipping any
    /// lines it sends before one that opens with `SSH-` (RFC 4253
    /// section 4.2). The returned line has no trailing carriage return or
    /// line feed, which is what the exchange hash covers.
    ///
    /// # Errors
    /// Where the socket failed or the peer sent no identification.
    pub fn banner(&mut self, ours: &str) -> Result<String> {
        self.writer
            .write_all(format!("{ours}\r\n").as_bytes())
            .map_err(|error| NetError::from_io("writing our identification", &error))?;
        self.writer
            .flush()
            .map_err(|error| NetError::from_io("flushing our identification", &error))?;
        for _ in 0..64 {
            let Some(line) = net::read::line(&mut self.reader)? else {
                break;
            };
            if line.starts_with("SSH-") {
                return Ok(line);
            }
        }
        Err(NetError::new("a peer that sent no SSH identification"))
    }

    /// Send one message, sealed by the outgoing cipher.
    ///
    /// # Errors
    /// Where the cipher or the socket failed.
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        let wire = self.tx.seal(self.tx_seq, payload)?;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        self.writer
            .write_all(&wire)
            .map_err(|error| NetError::from_io("writing a packet", &error))?;
        self.writer
            .flush()
            .map_err(|error| NetError::from_io("flushing a packet", &error))
    }

    /// Take the next message a reader waits for, opened by the incoming
    /// cipher: what any peer may send at any time dealt with first, as the
    /// module says.
    ///
    /// # Errors
    /// Where the socket, the cipher or the message authentication failed,
    /// or the peer disconnected or did not implement what was sent it.
    pub fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let payload = self.rx.open(self.rx_seq, &mut self.reader)?;
            self.rx_seq = self.rx_seq.wrapping_add(1);
            match payload.split_first() {
                Some((&(IGNORE | DEBUG | USERAUTH_BANNER), _)) => {}
                Some((&crate::kex::KEXINIT, _)) if self.client_exchange.is_some() => {
                    // Taking the context prevents recursive key exchanges.
                    let context = self
                        .client_exchange
                        .take()
                        .ok_or_else(|| NetError::new("missing SSH session"))?;
                    context.refresh(self, &payload)?;
                    self.client_exchange = Some(context);
                }
                Some((&GLOBAL_REQUEST, request)) => self.turn_down(request)?,
                Some((&DISCONNECT, body)) => return Err(disconnected(body)),
                Some((&UNIMPLEMENTED, body)) => return Err(unimplemented(body)),
                _ => return Ok(payload),
            }
        }
    }

    /// Turn the global request down, `request` what follows its message
    /// number, answering it where it asks for an answer: this end grants
    /// none.
    fn turn_down(&mut self, request: &[u8]) -> Result<()> {
        let mut reader = Cursor::new(request);
        let _name = reader.string()?;
        if reader.boolean()? {
            self.send(&[REQUEST_FAILURE])?;
        }
        Ok(())
    }

    /// Take one message and insist on its message number.
    ///
    /// # Errors
    /// Where the message is another than `expected`.
    pub fn expect(&mut self, expected: u8, what: &str) -> Result<Vec<u8>> {
        let payload = self.recv()?;
        match payload.first() {
            Some(&number) if number == expected => Ok(payload),
            Some(&number) => Err(NetError::new(format!(
                "expected {what} ({expected}), and the peer sent message {number}"
            ))),
            None => Err(NetError::new(format!(
                "an empty message where {what} was due"
            ))),
        }
    }

    /// End the conversation in words: an `SSH_MSG_DISCONNECT` giving the
    /// peer `reason` and `words` (RFC 4253 section 11.1).
    ///
    /// # Errors
    /// Where the cipher or the socket failed.
    pub fn disconnect(&mut self, reason: u32, words: &str) -> Result<()> {
        let mut message = Vec::new();
        message
            .byte(DISCONNECT)
            .u32_be(reason)
            .string(words.as_bytes())
            .string(b"");
        self.send(&message)
    }

    /// Switch both directions to the exchanged keys.
    pub fn rekey(&mut self, tx: Box<dyn Cipher>, rx: Box<dyn Cipher>) {
        self.tx = tx;
        self.rx = rx;
    }

    /// The socket the packets cross, for a check that the peer still has
    /// it open.
    #[must_use]
    pub const fn socket(&self) -> &TcpStream {
        &self.writer
    }
}

/// Why the peer disconnected, from its `SSH_MSG_DISCONNECT`, `body` what
/// follows the message number: its reason code and its own words, at most
/// [`QUOTED`] of them, nothing that is not printable.
fn disconnected(body: &[u8]) -> NetError {
    let mut reader = Cursor::new(body);
    let reason = reader.u32_be().unwrap_or_default();
    let said = reader.string().unwrap_or_default();
    let words: String = String::from_utf8_lossy(said)
        .chars()
        .filter(|letter| !letter.is_control())
        .take(QUOTED)
        .collect();
    NetError::new(format!(
        "the peer disconnected, reason {reason}: \"{words}\""
    ))
}

/// What the peer's `SSH_MSG_UNIMPLEMENTED` says, `body` what follows the
/// message number: the sequence number of the message it did not
/// implement, whose answer will never come.
fn unimplemented(body: &[u8]) -> NetError {
    let sequence = Cursor::new(body).u32_be().unwrap_or_default();
    NetError::new(format!(
        "the peer did not implement the message this end sent as packet {sequence}"
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Two connections in the clear, one each end of a loopback socket,
    /// each read waiting at most five seconds.
    pub(crate) fn pair() -> (Conn, Conn) {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("a local port should bind");
        let near = TcpStream::connect(
            listener
                .local_addr()
                .expect("the listener should have an address"),
        )
        .expect("it should connect");
        let (far, _) = listener.accept().expect("a connection should be accepted");
        for socket in [&near, &far] {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("a timeout should be set");
        }
        (
            Conn::new(near).expect("the near end should not panic"),
            Conn::new(far).expect("the far end should not panic"),
        )
    }

    fn global_request(name: &str, want_reply: bool) -> Vec<u8> {
        let mut request = Vec::new();
        request
            .byte(GLOBAL_REQUEST)
            .string(name.as_bytes())
            .boolean(want_reply);
        request
    }

    #[test]
    fn what_a_peer_may_send_at_any_time_is_passed_over_and_a_request_turned_down() {
        let (mut near, mut far) = pair();
        let mut ignore = Vec::new();
        ignore.byte(IGNORE).string(b"padding");
        let mut debug = Vec::new();
        debug
            .byte(DEBUG)
            .boolean(true)
            .string(b"a note")
            .string(b"");
        let mut banner = Vec::new();
        banner
            .byte(USERAUTH_BANNER)
            .string(b"Authorized use only")
            .string(b"");
        for message in [
            ignore,
            debug,
            banner,
            global_request("hostkeys-00@openssh.com", false),
            global_request("keepalive@openssh.com", true),
        ] {
            far.send(&message).expect("it should be sent");
        }
        far.send(&[42, 1, 2]).expect("it should be sent");

        assert_eq!(
            near.recv().expect("the message waited for should arrive"),
            [42, 1, 2]
        );
        // One answer, to the one request that asked for an answer.
        far.send(&[43]).expect("it should be sent");
        assert_eq!(
            far.recv().expect("it should be answered"),
            [REQUEST_FAILURE]
        );
        near.send(&[44]).expect("it should be sent");
        assert_eq!(far.recv().expect("nothing between should read"), [44]);
        assert_eq!(near.recv().expect("the next should read"), [43]);
    }

    #[test]
    fn a_disconnect_and_a_message_the_peer_did_not_implement_end_in_words() {
        let (mut near, mut far) = pair();
        let mut disconnect = Vec::new();
        disconnect
            .byte(DISCONNECT)
            .u32_be(11)
            .string(b"bye\r\n\x07now")
            .string(b"");
        far.send(&disconnect).expect("it should be sent");
        let said = near
            .recv()
            .expect_err("a disconnected peer should end it")
            .message;
        assert!(said.contains("reason 11"), "{said}");
        assert!(said.contains("\"byenow\""), "{said}");

        let mut unimplemented = Vec::new();
        unimplemented.byte(UNIMPLEMENTED).u32_be(7);
        far.send(&unimplemented).expect("it should be sent");
        let said = near
            .recv()
            .expect_err("what is not implemented should be refused")
            .message;
        assert!(said.contains("packet 7"), "{said}");
    }
}
