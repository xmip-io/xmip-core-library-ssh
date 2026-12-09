use super::*;

/// One key of each type a `key` secret holds.
fn every_type() -> [PrivateKey; 3] {
    [ED25519, ECDSA_P256, RSA].map(PrivateKey::drawn)
}

#[test]
fn a_key_of_each_type_ssh_keygen_writes_is_read_and_signs_what_its_public_half_verifies() {
    for key in every_type() {
        let read = PrivateKey::read(&key.written()).expect("the read should succeed");
        let signature = read.sign(b"signed data");

        assert_eq!(read.public().blob(), key.public().blob(), "{key:?}");
        assert_eq!(read.algorithm(), key.algorithm());
        assert!(
            key.public().verify(b"signed data", &signature).is_ok(),
            "{key:?}"
        );
        assert!(key.public().verify(b"another", &signature).is_err());
    }
}

#[test]
fn an_rsa_key_signs_under_sha_256_and_the_others_under_their_type() {
    let [ed25519, p256, rsa] = every_type();

    assert_eq!(ed25519.algorithm(), ED25519);
    assert_eq!(p256.algorithm(), ECDSA_P256);
    assert_eq!(rsa.algorithm(), RSA_SHA256);
    assert_eq!(rsa.public().algorithm(), RSA, "the key type stays ssh-rsa");
}

#[test]
fn the_offer_is_the_signature_algorithm_then_the_key_blob() {
    let key = PrivateKey::drawn(RSA);
    let offer = key.offer();
    let mut reader = Cursor::new(&offer);

    assert_eq!(reader.text().expect("an algorithm should read"), RSA_SHA256);
    assert_eq!(
        reader.string().expect("a blob should read"),
        key.public().blob()
    );
    assert!(reader.is_empty());
}

#[test]
fn a_key_it_cannot_read_is_refused_in_words_that_never_say_it() {
    let key = PrivateKey::drawn(ED25519);
    // A refusal's words are its message, which it is shown by.
    let refusal = |pem: &str| {
        PrivateKey::read(pem)
            .expect_err("it should be refused")
            .message
    };

    let encrypted = refusal(&key.written_as("aes256-ctr", (7, 7)));
    assert!(encrypted.contains("passphrase"), "{encrypted}");
    let wrong = refusal(&key.written_as("none", (7, 8)));
    assert!(wrong.contains("check words"), "{wrong}");
    let other = refusal("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----");
    assert!(other.contains("OPENSSH PRIVATE KEY"), "{other}");
    let written = key.written();
    let body: Vec<&str> = written
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    for refused in [encrypted, wrong, other] {
        assert!(refused.starts_with("the SSH private key is refused"));
        assert!(!body.iter().any(|line| refused.contains(line)), "{refused}");
    }
}

#[test]
fn a_key_whose_public_half_beside_it_is_another_keys_is_refused() {
    for key in every_type() {
        let mismatched = PrivateKey {
            public: PrivateKey::drawn(ED25519).public,
            signing: key.signing,
        };

        let refused = PrivateKey::read(&mismatched.written()).expect_err("it should be refused");

        assert!(refused.to_string().contains("not its own"), "{refused}");
    }
}

#[test]
fn the_debug_form_names_the_key_by_its_fingerprint_alone() {
    let key = PrivateKey::drawn(ECDSA_P256);
    let shown = format!("{key:?}");

    assert!(shown.contains(&key.public().fingerprint().to_string()));
    assert!(shown.contains(ECDSA_P256));
    assert!(!shown.contains("signing"), "{shown}");
}
