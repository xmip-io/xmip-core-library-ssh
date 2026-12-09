//! A channel's flow control (RFC 4254 section 5.2): how much each end may
//! send the other before it is granted more.
//!
//! Each end grants the other a window and takes it down by every byte of
//! data it is sent; the other sends no more than is left of it, and no more
//! in one message than the most it said one may carry. This end grants
//! [`WINDOW`] as a channel opens and again as the protocol above takes what
//! it holds — once what is left and held falls to half the window, or below
//! what a reader waits for — so a stream of any length crosses while no
//! more than the window is held; it refuses data past what it granted; and
//! it sends no more than the peer granted, waiting for the peer to grant
//! more. Until 2026-12-06 this end granted 64 MiB once and never more, so a
//! longer file stalled, and sent without regard to the peer's window,
//! which `OpenSSH` grants 2 MiB at a time and holds a peer to.

use net::NetError;

use crate::Result;

/// The window this end grants: `OpenSSH`'s own for a session, 2 MiB.
pub(crate) const WINDOW: u32 = 2 * 1024 * 1024;

/// The most one data message carries, either way: `OpenSSH`'s own.
pub(crate) const MAX_CHANNEL_PACKET: u32 = 32_768;

/// One channel's two windows.
#[derive(Debug)]
pub(crate) struct Window {
    /// What the peer may still send before it is granted more.
    granted: u32,
    /// What this end may still send before the peer grants more.
    allowed: u32,
    /// The most one data message to the peer carries: the peer's most and
    /// this end's, the less, and at least a byte.
    most: usize,
}

impl Window {
    /// A channel's as it opens: [`WINDOW`] granted, the peer having granted
    /// `allowed` and said `most` one message carries.
    pub(crate) fn new(allowed: u32, most: u32) -> Self {
        Self {
            granted: WINDOW,
            allowed,
            most: most.clamp(1, MAX_CHANNEL_PACKET) as usize,
        }
    }

    /// `length` bytes of data the peer sent, taken down from what it was
    /// granted.
    ///
    /// # Errors
    /// Where it sent past what it was granted.
    pub(crate) fn received(&mut self, length: usize) -> Result<()> {
        self.granted = u32::try_from(length)
            .ok()
            .and_then(|length| self.granted.checked_sub(length))
            .ok_or_else(|| {
                NetError::new(format!(
                    "a peer that sent {length} bytes on a channel granted {} more",
                    self.granted
                ))
            })?;
        Ok(())
    }

    /// What to grant the peer now, holding `held` bytes it sent that the
    /// protocol above has not taken, with a reader waiting for `need` bytes
    /// in all: nothing while what is left and held is over half the window
    /// and covers the need; else enough to bring it to the window, or to
    /// the need where that is more.
    pub(crate) fn grant(&mut self, held: usize, need: usize) -> Option<u32> {
        let window = WINDOW as usize;
        let have = (self.granted as usize).saturating_add(held);
        if have > window / 2 && have >= need {
            return None;
        }
        let more = u32::try_from(window.max(need).saturating_sub(have))
            .ok()
            .filter(|more| *more > 0)?;
        self.granted = self.granted.checked_add(more)?;
        Some(more)
    }

    /// The peer granted `more`: added to what this end may send, never
    /// past the 2^32 - 1 a window counts.
    pub(crate) const fn adjusted(&mut self, more: u32) {
        self.allowed = self.allowed.saturating_add(more);
    }

    /// How many of `wanted` bytes one data message may carry now: none
    /// while the peer has granted nothing more.
    pub(crate) fn sendable(&self, wanted: usize) -> usize {
        wanted.min(self.most).min(self.allowed as usize)
    }

    /// `length` bytes sent, taken down from what this end may send: none
    /// left where it is more.
    pub(crate) fn sent(&mut self, length: usize) {
        self.allowed = u32::try_from(length)
            .ok()
            .and_then(|length| self.allowed.checked_sub(length))
            .unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: usize = WINDOW as usize / 2;

    #[test]
    fn data_past_what_was_granted_is_refused() {
        let mut window = Window::new(0, MAX_CHANNEL_PACKET);
        window
            .received(WINDOW as usize - 1)
            .expect("it should be within");
        window
            .received(1)
            .expect("the last byte granted should be sent");
        let said = window
            .received(1)
            .expect_err("a read past it should fail")
            .message;
        assert!(said.contains("granted 0 more"), "{said}");
    }

    #[test]
    fn the_window_is_granted_again_once_half_is_taken_and_never_past_it() {
        let mut window = Window::new(0, MAX_CHANNEL_PACKET);
        window.received(HALF - 1).expect("it should be within");
        assert_eq!(window.grant(0, 1), None, "over half left");
        window.received(1).expect("it should be within");
        assert_eq!(
            window.grant(0, 1),
            Some(WINDOW / 2),
            "brought to the window"
        );
        // What is held unread counts: the peer is granted no more than the
        // reader will hold.
        window
            .received(WINDOW as usize - 10)
            .expect("it should be within");
        assert_eq!(window.grant(HALF, 1), None, "half held, over half in all");
        assert_eq!(window.grant(100, 1), Some(WINDOW - 110));
        window
            .received(WINDOW as usize - 100)
            .expect("all it was granted should be sent");
        assert!(window.received(1).is_err(), "and no more");
    }

    #[test]
    fn a_reader_waiting_for_more_than_the_window_is_granted_what_it_waits_for() {
        let mut window = Window::new(0, MAX_CHANNEL_PACKET);
        let need = WINDOW as usize * 3;
        let more = window.grant(0, need).expect("the window should be granted");
        assert_eq!(more as usize, need - WINDOW as usize);
        window
            .received(need)
            .expect("what it waited for should arrive, all of it");
        assert!(window.received(1).is_err());
    }

    #[test]
    fn a_message_carries_no_more_than_the_peer_granted_or_one_message_holds() {
        let mut window = Window::new(100, 40);
        assert_eq!(window.sendable(1000), 40, "the peer's most for a message");
        window.sent(40);
        window.sent(40);
        assert_eq!(window.sendable(1000), 20, "what is left of its window");
        window.sent(20);
        assert_eq!(window.sendable(1000), 0, "nothing until it grants more");
        window.adjusted(u32::MAX);
        window.adjusted(5);
        assert_eq!(window.allowed, u32::MAX, "never past what a window counts");
        let roomy = Window::new(u32::MAX, u32::MAX);
        assert_eq!(roomy.sendable(1 << 20), MAX_CHANNEL_PACKET as usize);
        assert_eq!(Window::new(10, 0).sendable(10), 1, "at least a byte");
    }
}
