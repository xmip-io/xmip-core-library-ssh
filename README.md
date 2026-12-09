# xmip-core-library-ssh

The Secure Shell (SSH) for Xmip, one copy: the wire types, the transport layer, user
authentication, a session channel, and the keys, signatures and fingerprints
every end of SSH in the estate reads. What a subsystem carries and what a
gate concludes from a key stay with the transport and the gate.

| Item | What it is |
| --- | --- |
| `SshRead` | Reads a `boolean`, a `string`, a `string` that is text, a positive `mpint` and a `name-list` off codec's `Cursor` (RFC 4251 section 5) |
| `SshWrite` | Writes a `boolean`, a `string`, an `mpint` and a `name-list` beside codec's `ByteWriter` |
| `packet::Conn` | The binary packet protocol over a TCP connection (RFC 4253 section 6): the identification exchange, read under `net::read`'s ceiling, and each message sealed and opened in turn; what any peer may send at any time is dealt with once, as `recv` reads: `IGNORE`, `DEBUG` and a `USERAUTH_BANNER` passed over, a `GLOBAL_REQUEST` turned down with `REQUEST_FAILURE` where it wants a reply, a `DISCONNECT` and an `UNIMPLEMENTED` ending in words; `disconnect` ends one in words to the peer. Until 2026-12-06 each was taken for the message an end waited for |
| `cipher` | `aes256-ctr` with `hmac-sha2-256` (RFC 4253 section 6.3, RFC 6668), its HMAC keyed once a direction, and the key derivation of section 7.2, over the estate's SHA-256 and HMAC (`codec::digest`); `directions` gives an end its two ciphers, a client sending under the letters A, C and E and a server under B, D and F. Until 2026-12-06 each end sent under the other direction's keys, which only another Xmip end could open |
| `kex` | The key exchange, both ends: `curve25519-sha256` (RFC 8731) with an `ssh-ed25519` host key (RFC 8709), one name offered on every axis; the shared secret agreed one way for both ends, and the exchange aborted as RFC 8731 section 3 defines it, the peer told in a `DISCONNECT` of reason `SSH_DISCONNECT_KEY_EXCHANGE_FAILED` and the end saying why, where the peer's ephemeral key is not 32 bytes or the secret is not contributory: all zeros, as a public key of small order makes it, known to anyone. Until 2026-12-09 both ends took the secret whatever it was (open problem 379) |
| `userauth` | RFC 4252, both ends: a client's password, or its public key through a `Signer` (`public_key`), which offers its algorithm and key blob and signs the section 7 signed data the client lays out, the request sent signed at once; `serve` admitting a password only where the check it is handed (`net::login::Check`) admits the user and the password offered, a key only where its signature verifies and then the check admits the user and the key (`net::login::OfferedKey`) — an unsigned query whether a key would do is answered with a failure, never `SSH_MSG_USERAUTH_PK_OK` (open problem 291) — and letting a client go after `MOST_ATTEMPTS` (6) requests; `signed_data` writes what a public-key authentication signs (section 7) and `SignedData::read` takes it apart |
| `private_key` | A private key as OpenSSH keeps it, `openssh-key-v1` armored as `OPENSSH PRIVATE KEY` by the estate's one PEM (`codec::pem`, 70-column lines as `ssh-keygen` writes them): `PrivateKey::read` reads one unencrypted `ssh-ed25519`, `ecdsa-sha2-nistp256` or `ssh-rsa` key, what a `key` secret holds (ADR-0019, amendment 2026-10-29), refusing an encrypted one, another type, or a public half that is not its own in words never repeating the key; `offer` and `sign` are what the ssh-key presenter says — an RSA key signs `rsa-sha2-256`; behind `test-support`, `drawn` and `written` make and write one of each type |
| `channel::Channel` | One session channel and a subsystem over it (RFC 4254 section 6.5) as a byte stream, a frame reassembled across channel messages, and the close from both ends; each direction held to its window (section 5.2): this end grants 2 MiB and grants it again with `WINDOW_ADJUST` once half is taken, or what a reader waits for, refuses data past its grant, and sends no more than the peer granted, in messages no longer than the peer's maximum packet; a channel request turned down with `CHANNEL_FAILURE` where it wants a reply, and extended data counted and dropped. Until 2026-12-06 it granted 64 MiB once and read neither the peer's window nor its maximum packet, so a longer file stalled |
| `key::PublicKey` | A key blob — `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa` — and the check of a signature blob made with it: Ed25519 strictly, RSA under `rsa-sha2-256` only, SHA-1 refused by name; `signature_blob`, `sign_ed25519`, `sign_p256` and `sign_rsa_sha256` write one, held to the vectors of RFC 8032 and RFC 6979 and the layouts of RFC 8709 and RFC 5656 |
| `Fingerprint` | `SHA256:<base64>` as OpenSSH prints it, of a blob or read back from text, padded or not |

A `byte`, a `uint32` and a `uint64` are codec's own (`byte`, `u32_be`,
`u64_be`). A refusal is `net::NetError`: a connection's failure keeps its
kind, so a transport retries it as it would any connection's, and anything a
peer sent that is not SSH is the peer's and never retried.

`transport/sftp` runs its file protocol over `channel::Channel` and keeps its
client and its in-process far end; `authenticate/ssh-key` checks
`PublicKey` signatures over `SignedData` and keeps the `authorized_keys`
line inward, and outward presents a `PrivateKey` as the `Signer` the SFTP
client hands `userauth::public_key` (ADR-0019 clause 3, amendment
2026-12-04); `identify/ssh-key` reads a `Fingerprint` (ADR-0050,
amendments 2026-09-25 and 2026-09-28).

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
