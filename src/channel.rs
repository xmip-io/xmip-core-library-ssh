//! One session channel and a subsystem over it (RFC 4254 section 6.5): the
//! client opens a session, asks for the subsystem by name — `sftp` — and
//! from then on the channel is a byte stream in each direction. The
//! protocol above frames its own packets over that stream, so a single
//! packet may cross more than one `SSH_MSG_CHANNEL_DATA` and the reader
//! reassembles it.
//!
//! Each direction is held to its window (`window.rs`): the peer is
//! granted more as what it sent is read, and this end sends no more than
//! it was granted, waiting for more. What the peer says on the channel
//! beside its data is dealt with as it comes: a window granted is counted,
//! a request — `OpenSSH`'s `exit-status`, its `keepalive@openssh.com` — is
//! turned down, answered where it asks for an answer, and data on another
//! stream, a subsystem's diagnostics on its standard error, is counted
//! against the window and passed over. Until 2026-12-06 any of them but a
//! window granted was refused, and the windows were not kept.

use std::collections::VecDeque;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::NetError;

use crate::packet::Conn;
use crate::window::{MAX_CHANNEL_PACKET, WINDOW, Window};
use crate::{Result, SshRead, SshWrite};

/// Open a channel.
pub const CHANNEL_OPEN: u8 = 90;
/// Confirm one.
const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
/// Grant the peer more window.
const CHANNEL_WINDOW_ADJUST: u8 = 93;
/// Carry channel bytes.
const CHANNEL_DATA: u8 = 94;
/// Carry bytes of another stream, a standard error.
const CHANNEL_EXTENDED_DATA: u8 = 95;
/// The peer will send no more.
const CHANNEL_EOF: u8 = 96;
/// The peer is done with the channel.
pub const CHANNEL_CLOSE: u8 = 97;
/// Ask something of a channel.
const CHANNEL_REQUEST: u8 = 98;
/// The request was granted.
const CHANNEL_SUCCESS: u8 = 99;
/// The request was turned down.
const CHANNEL_FAILURE: u8 = 100;

/// The requests a far end turns down before the subsystem's, an
/// environment variable each, as `OpenSSH`'s client sends: more is a
/// client that asks for something else.
const MOST_REQUESTS: usize = 16;

/// The most one read of the stream holds whole.
const ONE_READ: &str = "one SSH channel read holds";

/// A session channel as a byte stream, with the peer's channel number, the
/// bytes it has sent that the protocol above has not yet read, and the two
/// windows.
pub struct Channel<'conn> {
    conn: &'conn mut Conn,
    remote_id: u32,
    incoming: VecDeque<u8>,
    window: Window,
    eof: bool,
    closed: bool,
    /// Each data message on its way, kept between them.
    out: Vec<u8>,
}

/// Not the bytes buffered either way.
impl core::fmt::Debug for Channel<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("conn", &self.conn)
            .field("remote_id", &self.remote_id)
            .field("buffered", &self.incoming.len())
            .field("window", &self.window)
            .field("eof", &self.eof)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// What one message on the channel was, to the reader that took it.
enum Heard {
    /// Data, a window, an end or a request turned down: the channel moved.
    Moved,
    /// The answer to this end's own request: granted or not.
    Answered(bool),
}

impl<'conn> Channel<'conn> {
    /// A channel to the peer's `remote_id`, its windows `window`.
    const fn new(conn: &'conn mut Conn, remote_id: u32, window: Window) -> Self {
        Self {
            conn,
            remote_id,
            incoming: VecDeque::new(),
            window,
            eof: false,
            closed: false,
            out: Vec::new(),
        }
    }

    /// Open a session channel and start `subsystem` on it (the client).
    ///
    /// # Errors
    /// Where the open or the subsystem request was refused.
    pub fn open(conn: &'conn mut Conn, subsystem: &str) -> Result<Self> {
        let mut open = Vec::new();
        open.byte(CHANNEL_OPEN)
            .string(b"session")
            .u32_be(0)
            .u32_be(WINDOW)
            .u32_be(MAX_CHANNEL_PACKET);
        conn.send(&open)?;

        let confirmation = conn.expect(CHANNEL_OPEN_CONFIRMATION, "the channel confirmation")?;
        let mut reader = Cursor::new(confirmation.get(1..).unwrap_or_default());
        let _local = reader.u32_be()?;
        let remote_id = reader.u32_be()?;
        let window = Window::new(reader.u32_be()?, reader.u32_be()?);
        let mut channel = Self::new(conn, remote_id, window);

        let mut request = Vec::new();
        request
            .byte(CHANNEL_REQUEST)
            .u32_be(remote_id)
            .string(b"subsystem")
            .boolean(true)
            .string(subsystem.as_bytes());
        channel.conn.send(&request)?;
        channel.answered("the subsystem")?;
        Ok(channel)
    }

    /// Accept a session channel and the request for `subsystem` on it (the
    /// far end), turning down what the client asks before it.
    ///
    /// # Errors
    /// Where the open was not a session or the request not `subsystem`.
    pub fn accept(conn: &'conn mut Conn, subsystem: &str) -> Result<Self> {
        let open = conn.expect(CHANNEL_OPEN, "a channel open")?;
        let mut reader = Cursor::new(open.get(1..).unwrap_or_default());
        if reader.string()? != b"session" {
            return Err(NetError::new("a channel open that was not for a session"));
        }
        let remote_id = reader.u32_be()?;
        let window = Window::new(reader.u32_be()?, reader.u32_be()?);

        let mut confirmation = Vec::new();
        confirmation
            .byte(CHANNEL_OPEN_CONFIRMATION)
            .u32_be(remote_id)
            .u32_be(0)
            .u32_be(WINDOW)
            .u32_be(MAX_CHANNEL_PACKET);
        conn.send(&confirmation)?;
        let mut channel = Self::new(conn, remote_id, window);
        channel.subsystem_asked(subsystem)?;
        Ok(channel)
    }

    /// Wait for the request to start `subsystem` and grant it, turning
    /// down each other request before it.
    fn subsystem_asked(&mut self, subsystem: &str) -> Result<()> {
        for _ in 0..MOST_REQUESTS {
            let request = self.conn.expect(CHANNEL_REQUEST, "a channel request")?;
            let mut reader = Cursor::new(request.get(1..).unwrap_or_default());
            let _recipient = reader.u32_be()?;
            let kind = reader.string()?;
            let want_reply = reader.boolean()?;
            if kind != b"subsystem" {
                if want_reply {
                    self.answer(CHANNEL_FAILURE)?;
                }
                continue;
            }
            let asked = reader.text()?;
            if asked != subsystem {
                return Err(NetError::new(format!(
                    "the subsystem '{asked}' where {subsystem} was due"
                )));
            }
            return self.answer(CHANNEL_SUCCESS);
        }
        Err(NetError::new(format!(
            "a client that asked {MOST_REQUESTS} things before the subsystem"
        )))
    }

    /// Answer the peer's request on the channel: `answer` is
    /// [`CHANNEL_SUCCESS`] or [`CHANNEL_FAILURE`].
    fn answer(&mut self, answer: u8) -> Result<()> {
        let mut said = Vec::new();
        said.byte(answer).u32_be(self.remote_id);
        self.conn.send(&said)
    }

    /// Wait for the answer to this end's request for `what`.
    fn answered(&mut self, what: &str) -> Result<()> {
        loop {
            if self.closed {
                return Err(NetError::new(format!(
                    "the peer closed the channel before it answered {what}"
                )));
            }
            match self.heard(0)? {
                Heard::Answered(true) => return Ok(()),
                Heard::Answered(false) => {
                    return Err(NetError::new(format!("the peer turned down {what}")));
                }
                Heard::Moved => {}
            }
        }
    }

    /// Write `bytes` to the channel, each message no more than the peer
    /// said one carries and all of them no more than it granted, waiting
    /// for it to grant more.
    ///
    /// # Errors
    /// Where the socket failed, or the peer closed the channel before it
    /// granted room for all of it.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let take = self.window.sendable(rest.len());
            if take == 0 {
                if self.closed {
                    return Err(NetError::new(
                        "the peer closed the channel before it took what was written",
                    ));
                }
                self.pump(0)?;
                continue;
            }
            let (chunk, after) = rest.split_at(take);
            self.out.clear();
            self.out
                .byte(CHANNEL_DATA)
                .u32_be(self.remote_id)
                .string(chunk);
            self.conn.send(&self.out)?;
            self.window.sent(take);
            rest = after;
        }
        Ok(())
    }

    /// Read exactly `n` bytes from the channel stream.
    ///
    /// # Errors
    /// Where `n` is more than one read holds (`net::MAX_BODY`), or the
    /// channel ended before `n` bytes had arrived.
    pub fn read_exact(&mut self, n: usize) -> Result<Vec<u8>> {
        net::ceiling::within(n, net::MAX_BODY, ONE_READ)?;
        while self.incoming.len() < n {
            if self.done() {
                return Err(NetError::new(
                    "the channel closed before the reply was complete",
                ));
            }
            self.pump(n)?;
        }
        Ok(self.incoming.drain(..n).collect())
    }

    /// Read one more message off the connection into the channel state, a
    /// reader waiting for `need` bytes in all.
    fn pump(&mut self, need: usize) -> Result<()> {
        match self.heard(need)? {
            Heard::Moved => Ok(()),
            Heard::Answered(_) => Err(NetError::new(
                "an answer on the channel to a request this end did not make",
            )),
        }
    }

    /// The next message on the channel, taken into its state: the peer
    /// granted more first where what it may send and what is held fell
    /// short (`Window::grant`), so it is never left waiting on this end.
    fn heard(&mut self, need: usize) -> Result<Heard> {
        if let Some(more) = self.window.grant(self.incoming.len(), need) {
            let mut adjust = Vec::new();
            adjust
                .byte(CHANNEL_WINDOW_ADJUST)
                .u32_be(self.remote_id)
                .u32_be(more);
            self.conn.send(&adjust)?;
        }
        let message = self.conn.recv()?;
        let mut reader = Cursor::new(message.get(1..).unwrap_or_default());
        match message.first().copied() {
            Some(CHANNEL_DATA) => {
                let _recipient = reader.u32_be()?;
                let data = reader.string()?;
                self.window.received(data.len())?;
                self.incoming.extend(data.iter().copied());
            }
            Some(CHANNEL_EXTENDED_DATA) => {
                let (_recipient, _stream) = (reader.u32_be()?, reader.u32_be()?);
                self.window.received(reader.string()?.len())?;
            }
            Some(CHANNEL_WINDOW_ADJUST) => {
                let _recipient = reader.u32_be()?;
                self.window.adjusted(reader.u32_be()?);
            }
            Some(CHANNEL_EOF) => self.eof = true,
            Some(CHANNEL_CLOSE) => self.closed = true,
            Some(CHANNEL_REQUEST) => {
                let (_recipient, _kind) = (reader.u32_be()?, reader.string()?);
                if reader.boolean()? {
                    self.answer(CHANNEL_FAILURE)?;
                }
            }
            Some(CHANNEL_SUCCESS) => return Ok(Heard::Answered(true)),
            Some(CHANNEL_FAILURE) => return Ok(Heard::Answered(false)),
            other => {
                return Err(NetError::new(format!(
                    "an unexpected message {other:?} on the channel"
                )));
            }
        }
        Ok(Heard::Moved)
    }

    /// Whether the peer has said it will send no more.
    #[must_use]
    pub const fn done(&self) -> bool {
        self.eof || self.closed
    }

    /// The next length-prefixed frame off the stream, or `None` where the
    /// channel ended with no whole header left to give — which is how the
    /// far end learns the client is done rather than by an error.
    ///
    /// # Errors
    /// Where the socket failed or a frame was cut short.
    pub fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        while self.incoming.len() < 4 {
            if self.done() {
                return Ok(None);
            }
            self.pump(4)?;
        }
        let mut header = [0u8; 4];
        for (slot, byte) in header.iter_mut().zip(&self.incoming) {
            *slot = *byte;
        }
        let whole = usize::try_from(u32::from_be_bytes(header))
            .ok()
            .and_then(|length| length.checked_add(4))
            .ok_or_else(|| NetError::new(format!("a frame longer than {ONE_READ}")))?;
        let mut full = self.read_exact(whole)?;
        full.drain(..4);
        Ok(Some(full))
    }

    /// Say goodbye, from either end: end of data, then close, and take the
    /// peer's close in answer (RFC 4254 section 5.3), so a connection kept
    /// for the next channel carries nothing of this one. A peer that hangs
    /// up instead has closed the channel as surely; the connection it
    /// leaves is not kept.
    ///
    /// # Errors
    /// Where the socket failed before the close was sent.
    pub fn close(&mut self) -> Result<()> {
        let mut eof = Vec::new();
        eof.byte(CHANNEL_EOF).u32_be(self.remote_id);
        self.conn.send(&eof)?;
        let mut close = Vec::new();
        close.byte(CHANNEL_CLOSE).u32_be(self.remote_id);
        self.conn.send(&close)?;
        while !self.closed {
            match self.conn.recv() {
                Ok(message) => self.closed = message.first() == Some(&CHANNEL_CLOSE),
                Err(_) => break,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
