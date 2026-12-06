//! A channel held to its two windows, and what a peer says beside its data,
//! over a loopback socket in the clear: an Xmip end each side, or an end a
//! test speaks for the peer.

use super::*;
use crate::packet::tests::pair;

/// The far end's channel number, which every message to it carries.
const FAR: u32 = 7;

/// `length` bytes that differ from their neighbors.
fn patterned(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at % 251).expect("a byte"))
        .collect()
}

/// Speak for the far end of a channel `near` opens: confirm it, granting
/// `window` and saying `most` for one message, and grant the subsystem.
fn confirmed(far: &mut Conn, window: u32, most: u32) {
    far.expect(CHANNEL_OPEN, "the open").expect("opened");
    let mut confirmation = Vec::new();
    confirmation
        .byte(CHANNEL_OPEN_CONFIRMATION)
        .u32_be(0)
        .u32_be(FAR)
        .u32_be(window)
        .u32_be(most);
    far.send(&confirmation).expect("confirmed");
    far.expect(CHANNEL_REQUEST, "the subsystem").expect("asked");
    let mut granted = Vec::new();
    granted.byte(CHANNEL_SUCCESS).u32_be(0);
    far.send(&granted).expect("granted");
}

/// A channel `near` opens, the far end confirming it as [`confirmed`]
/// does: the channel, and the far end to speak for after.
fn opened(near: &mut Conn, far: Conn, window: u32, most: u32) -> (Channel<'_>, Conn) {
    let confirming = std::thread::spawn(move || {
        let mut far = far;
        confirmed(&mut far, window, most);
        far
    });
    let channel = Channel::open(near, "sftp").expect("opened");
    (channel, confirming.join().expect("confirmed"))
}

/// `data` on the near end's channel, as the far end sends it.
fn data(data: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.byte(CHANNEL_DATA).u32_be(0).string(data);
    message
}

/// Until 2026-12-06 each end granted 64 MiB once and never more, so a
/// longer file stalled at it; at a window of 2 MiB the same stream would
/// stall at the first.
#[test]
fn a_stream_longer_than_the_window_crosses_both_ways() {
    let long = patterned(WINDOW as usize * 3 + 7);
    let (mut near, mut far) = pair();
    let sent = long.clone();
    let far_end = std::thread::spawn(move || {
        let mut channel = Channel::accept(&mut far, "sftp").expect("accepted");
        let read = channel.read_exact(sent.len()).expect("read whole");
        channel.write(&read).expect("written back");
        channel.close().expect("closed");
        read == sent
    });
    let mut channel = Channel::open(&mut near, "sftp").expect("opened");
    channel.write(&long).expect("written");
    let back = channel.read_exact(long.len()).expect("read back whole");
    channel.close().expect("closed");
    assert!(far_end.join().expect("the far end"), "the far end read it");
    assert!(back == long, "read back as written");
}

#[test]
fn a_writer_sends_no_more_than_the_peer_granted_and_waits_for_more() {
    const GRANTED: u32 = 100;
    let (mut near, mut far) = pair();
    let far_end = std::thread::spawn(move || {
        confirmed(&mut far, GRANTED, 40);
        let (mut granted, mut received) = (GRANTED as usize, 0);
        while received < 1_000 {
            let message = far.expect(CHANNEL_DATA, "data").expect("data");
            let mut reader = Cursor::new(&message[1..]);
            assert_eq!(reader.u32_be().expect("recipient"), FAR);
            let length = reader.string().expect("its data").len();
            assert!(length <= 40, "{length} bytes in one message");
            received += length;
            assert!(received <= granted, "{received} sent of {granted} granted");
            if received == granted {
                let mut adjust = Vec::new();
                adjust.byte(CHANNEL_WINDOW_ADJUST).u32_be(0).u32_be(GRANTED);
                far.send(&adjust).expect("granted more");
                granted += GRANTED as usize;
            }
        }
        received
    });
    let mut channel = Channel::open(&mut near, "sftp").expect("opened");
    channel
        .write(&patterned(1_000))
        .expect("written, a window at a time");
    assert_eq!(far_end.join().expect("the far end"), 1_000);
}

#[test]
fn a_peer_sending_past_what_it_was_granted_is_refused() {
    let (mut near, far) = pair();
    let (mut channel, mut far) = opened(&mut near, far, WINDOW, MAX_CHANNEL_PACKET);
    let sending = std::thread::spawn(move || {
        let chunk = patterned(MAX_CHANNEL_PACKET as usize);
        for _ in 0..WINDOW / MAX_CHANNEL_PACKET {
            far.send(&data(&chunk)).expect("sent");
        }
        // Granted one byte more as the reader waits for it, it sends two.
        far.send(&data(b"ab")).expect("sent");
        far
    });
    let said = channel
        .read_exact(WINDOW as usize + 1)
        .expect_err("past the window")
        .message;
    assert!(said.contains("sent 2 bytes"), "{said}");
    assert!(said.contains("granted 1 more"), "{said}");
    drop(sending.join().expect("the far end"));
}

#[test]
fn a_request_and_another_streams_data_are_dealt_with_as_they_come() {
    let (mut near, far) = pair();
    let (mut channel, mut far) = opened(&mut near, far, WINDOW, MAX_CHANNEL_PACKET);
    let mut keepalive = Vec::new();
    keepalive
        .byte(CHANNEL_REQUEST)
        .u32_be(0)
        .string(b"keepalive@openssh.com")
        .boolean(true);
    let mut exit = Vec::new();
    exit.byte(CHANNEL_REQUEST)
        .u32_be(0)
        .string(b"exit-status")
        .boolean(false)
        .u32_be(0);
    let mut diagnostic = Vec::new();
    diagnostic
        .byte(CHANNEL_EXTENDED_DATA)
        .u32_be(0)
        .u32_be(1)
        .string(b"a diagnostic");
    for message in [keepalive, exit, diagnostic, data(b"data")] {
        far.send(&message).expect("sent");
    }

    assert_eq!(channel.read_exact(4).expect("the data"), b"data");
    let mut failure = Vec::new();
    failure.byte(CHANNEL_FAILURE).u32_be(FAR);
    assert_eq!(far.recv().expect("answered"), failure, "turned down");
    channel.write(b"x").expect("written");
    assert_eq!(
        far.recv().expect("the next"),
        {
            let mut next = Vec::new();
            next.byte(CHANNEL_DATA).u32_be(FAR).string(b"x");
            next
        },
        "one answer, to the one request that asked for one"
    );
}

#[test]
fn a_far_end_turns_down_what_is_asked_before_the_subsystem_and_grants_it() {
    let (mut near, mut far) = pair();
    let mut open = Vec::new();
    open.byte(CHANNEL_OPEN)
        .string(b"session")
        .u32_be(3)
        .u32_be(WINDOW)
        .u32_be(MAX_CHANNEL_PACKET);
    let mut environment = Vec::new();
    environment
        .byte(CHANNEL_REQUEST)
        .u32_be(0)
        .string(b"env")
        .boolean(true)
        .string(b"LANG")
        .string(b"C");
    let mut subsystem = Vec::new();
    subsystem
        .byte(CHANNEL_REQUEST)
        .u32_be(0)
        .string(b"subsystem")
        .boolean(true)
        .string(b"sftp");
    for message in [open, environment, subsystem] {
        near.send(&message).expect("sent");
    }
    Channel::accept(&mut far, "sftp").expect("accepted");
    let answers: Vec<u8> = (0..3).map(|_| near.recv().expect("answered")[0]).collect();
    assert_eq!(
        answers,
        [CHANNEL_OPEN_CONFIRMATION, CHANNEL_FAILURE, CHANNEL_SUCCESS]
    );
}

#[test]
fn a_subsystem_turned_down_is_said_so() {
    let (mut near, mut far) = pair();
    let far_end = std::thread::spawn(move || {
        far.expect(CHANNEL_OPEN, "the open").expect("opened");
        let mut confirmation = Vec::new();
        confirmation
            .byte(CHANNEL_OPEN_CONFIRMATION)
            .u32_be(0)
            .u32_be(FAR)
            .u32_be(WINDOW)
            .u32_be(MAX_CHANNEL_PACKET);
        far.send(&confirmation).expect("confirmed");
        far.expect(CHANNEL_REQUEST, "the subsystem").expect("asked");
        let mut refused = Vec::new();
        refused.byte(CHANNEL_FAILURE).u32_be(0);
        far.send(&refused).expect("turned down");
    });
    let Err(refused) = Channel::open(&mut near, "sftp") else {
        panic!("a subsystem the peer turned down");
    };
    assert!(
        refused.message.contains("turned down the subsystem"),
        "{refused}"
    );
    far_end.join().expect("the far end");
}
