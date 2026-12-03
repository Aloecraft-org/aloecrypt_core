// tests/symmetric.rs
// Hash, HMAC, the password KDF, and the chunked password cipher.

use aloecrypt_core::error::{StatusCode, StatusCodeEnum};
use aloecrypt_core::hash::*;
use aloecrypt_core::password::*;
use aloecrypt_core::password_api::*;
use aloecrypt_core::pkdf::*;
use aloecrypt_core::pkdf_api::*;

// ---------------------------------------------------------------- hash/hmac

#[test]
fn hash_is_deterministic() {
    assert_eq!(
        hash(b"salt", b"ikm", "domain"),
        hash(b"salt", b"ikm", "domain")
    );
}

#[test]
fn hash_depends_on_every_input() {
    let base = hash(b"salt", b"ikm", "domain");
    assert_ne!(base, hash(b"SALT", b"ikm", "domain"), "salt ignored");
    assert_ne!(base, hash(b"salt", b"IKM", "domain"), "ikm ignored");
    assert_ne!(base, hash(b"salt", b"ikm", "DOMAIN"), "domain ignored");
}

#[test]
fn hmac_is_deterministic_and_depends_on_its_key() {
    assert_eq!(hmac(b"msg", b"key", "d"), hmac(b"msg", b"key", "d"));
    assert_ne!(hmac(b"msg", b"key", "d"), hmac(b"msg", b"kez", "d"));
}

// Pinned against an independent HMAC-Keccak-256 (pycryptodome Keccak, HMAC
// written out by hand) over the same length-framed message. The second key is
// longer than Keccak-256's 136-byte block, so it exercises the key-hashing
// branch. Every derived key in the crate goes through this function.
#[test]
fn hmac_output_matches_an_independent_implementation() {
    let cases: [(&[u8], &[u8], &str, [u8; 32]); 3] = [
        (
            b"salt",
            b"ikm-key-material",
            "aloe.domain",
            [
                0x65, 0xd5, 0x46, 0x77, 0x61, 0xeb, 0x8c, 0x34, 0x19, 0x33, 0xc3, 0xb3, 0xe5, 0x55,
                0x57, 0xe3, 0x89, 0xd9, 0xda, 0xdb, 0x3c, 0x89, 0x8d, 0x11, 0x25, 0x17, 0x91, 0x00,
                0x7d, 0xa2, 0xd5, 0xa2,
            ],
        ),
        (
            b"",
            &[7u8; 300],
            "",
            [
                0xd2, 0xd6, 0xfc, 0x19, 0x03, 0x06, 0xad, 0xee, 0x06, 0x47, 0xa7, 0xc4, 0x30, 0xd9,
                0xb2, 0xa4, 0x00, 0x1b, 0x1d, 0x54, 0x25, 0xb7, 0xb4, 0xae, 0x1f, 0x97, 0x84, 0xc1,
                0xdf, 0xfe, 0x61, 0x5b,
            ],
        ),
        (
            b"",
            b"",
            "",
            [
                0xd0, 0xe6, 0xde, 0x93, 0x3b, 0x90, 0xe9, 0xe8, 0xe2, 0x31, 0xcf, 0x47, 0xb8, 0x56,
                0x87, 0x11, 0x59, 0x3a, 0x3b, 0x8e, 0xee, 0x4c, 0xd1, 0x7e, 0x4f, 0x2b, 0xda, 0x01,
                0xcc, 0xe0, 0x9a, 0x95,
            ],
        ),
    ];
    for (salt, ikm, domain, want) in cases {
        assert_eq!(hmac(salt, ikm, domain), want, "key length {}", ikm.len());
    }
}

#[test]
fn domain_separation_actually_separates() {
    let a = domain_hash(b"same input", "purpose.a");
    let b = domain_hash(b"same input", "purpose.b");
    assert_ne!(a, b, "different domains produced the same hash");
}

#[test]
fn hash_inputs_are_unambiguously_framed() {
    // hash("ab","c",d) and hash("a","bc",d) are different logical inputs and
    // must not collide. They did until the fields were length-prefixed.
    assert_ne!(
        hash(b"ab", b"c", "d"),
        hash(b"a", b"bc", "d"),
        "ambiguous framing: salt/ikm boundary is not encoded"
    );
    assert_ne!(
        hash(b"a", b"bcd", "e"),
        hash(b"abc", b"d", "e"),
        "ambiguous framing at a different split"
    );
    assert_ne!(
        hmac(b"ab", b"key", "c"),
        hmac(b"a", b"key", "bc"),
        "ambiguous framing between the hmac salt and domain"
    );
}

// ---------------------------------------------------------------------- KDF

#[test]
fn pbkdf_is_deterministic_and_salt_dependent() {
    assert_eq!(pbkdf(b"pw", b"salt", 1), pbkdf(b"pw", b"salt", 1));
    assert_ne!(pbkdf(b"pw", b"salt", 1), pbkdf(b"pw", b"pepper", 1));
    assert_ne!(pbkdf(b"pw", b"salt", 1), pbkdf(b"px", b"salt", 1));
}

#[test]
fn pbkdf_iteration_count_changes_the_output() {
    assert_ne!(
        pbkdf(b"pw", b"salt", 1),
        pbkdf(b"pw", b"salt", 2),
        "iteration count had no effect"
    );
}

#[test]
fn pbkdf_accepts_any_salt_length() {
    // Argon2 itself rejects salts under 8 bytes; the API contract here has
    // always been "any salt, including none", which the salt normalization
    // preserves. An empty salt must work and still differ from a present one.
    let none = pbkdf(b"pw", b"", 1);
    let long = pbkdf(b"pw", &[7u8; 100], 1);
    assert_ne!(none, long, "salt ignored after normalization");
    assert_eq!(
        none,
        pbkdf_with_iters(b"pw", 1),
        "empty-salt paths disagree"
    );
}

#[test]
fn pbkdf_zero_iterations_clamps_rather_than_panics() {
    // t_cost 0 is outside Argon2's domain; the wire can still send it. It
    // must derive at the minimum pass count, not take the module down.
    assert_eq!(pbkdf(b"pw", b"salt", 0), pbkdf(b"pw", b"salt", 1));
}

// This was #[ignore]d while pbkdf was ten iterations of a plain SHAKE-256
// chain -- no memory hardness, no stretching. It now derives with Argon2id,
// and these are the floors the defaults must not quietly sink below.
#[test]
fn pbkdf_default_cost_is_defensible() {
    #[cfg(feature = "host_kdf")]
    {
        // The OWASP-recommended Argon2id tier: 19 MiB, 2 passes.
        assert!(PBKDF_M_COST_KIB >= 19 * 1024, "hosted memory cost lowered");
        assert!(PBKDF_DEFAULT_ITERS >= 2, "hosted pass count lowered");
    }
    #[cfg(not(feature = "host_kdf"))]
    {
        // Memory is capped by the device; passes partially compensate.
        assert!(PBKDF_M_COST_KIB >= 64, "embedded memory cost lowered");
        assert!(PBKDF_DEFAULT_ITERS >= 4, "embedded pass count lowered");
    }
}

// Pinned against argon2-cffi (the phc-winner-argon2 C reference): Argon2id
// v19, p=1, 32-byte output, salt = keccak256 of the length-framed fields
// ("", "salt", "aloecrypt.pkdf.salt.v1"). Any change here changes every key
// ever derived from a password, so drift must be deliberate, not accidental.
#[test]
fn pbkdf_output_matches_the_reference_implementation() {
    #[cfg(feature = "host_kdf")]
    // m=19456, t=1
    const EXPECTED: [u8; PBKDF_KEY_SZ] = [
        0x3f, 0x0c, 0xc3, 0x6f, 0x09, 0x41, 0xf7, 0xb8, 0xba, 0xa7, 0x98, 0x57, 0x10, 0x12, 0x19,
        0x1c, 0x17, 0x94, 0x66, 0xdb, 0xc7, 0x9a, 0x71, 0x32, 0x56, 0x8a, 0x1d, 0xbd, 0x72, 0xa2,
        0xa7, 0x9c,
    ];
    #[cfg(not(feature = "host_kdf"))]
    // m=64, t=1
    const EXPECTED: [u8; PBKDF_KEY_SZ] = [
        0x97, 0x56, 0x3a, 0x90, 0x8d, 0xe9, 0x27, 0x61, 0x70, 0x8c, 0x81, 0xa1, 0x79, 0xbf, 0xf4,
        0x37, 0x3f, 0xee, 0x62, 0x16, 0xb6, 0x9b, 0x15, 0x68, 0x9d, 0xb9, 0x01, 0x21, 0x18, 0x99,
        0x95, 0x09,
    ];
    assert_eq!(pbkdf(b"password", b"salt", 1), EXPECTED);
}

// ---------------------------------------------------------- password cipher

fn cipher_for(data: &[u8], key_byte: u8) -> PasswordCipher {
    PasswordCipher::new(data, [key_byte; PBKDF_KEY_SZ], [9u8; PASSWORD_NONCE_SZ])
}

fn encrypt_all(data: &[u8], key_byte: u8) -> Vec<u8> {
    let mut cipher = cipher_for(data, key_byte);
    let mut out = Vec::new();
    loop {
        let result = password_encrypt_next(data, &mut cipher);
        out.extend_from_slice(&result.next_chunk);
        if result.is_done != 0 {
            break;
        }
    }
    out
}

fn decrypt_all(ciphertext: &[u8], plain_len: usize, key_byte: u8) -> Result<Vec<u8>, StatusCode> {
    let mut cipher = PasswordCipher {
        key: [key_byte; PBKDF_KEY_SZ],
        nonce: [9u8; PASSWORD_NONCE_SZ],
        counter: 0,
        n_bytes: plain_len as u64,
        chunk_sz: PASSWORD_CIPHER_CHUNK_SZ as u64,
    };
    let mut out = Vec::new();
    loop {
        let result = password_decrypt_next(ciphertext, &mut cipher)?;
        let n = result.n_bytes as usize;
        out.extend_from_slice(&result.next_chunk[..n.min(result.next_chunk.len())]);
        if result.is_done != 0 {
            break;
        }
    }
    Ok(out)
}

// Pinned against pycryptodome's ChaCha20-Poly1305 for two consecutive chunks,
// so the per-chunk nonce (counter XOR caller nonce) is checked along with the
// AEAD itself. The tag covers the whole chunk, so the first 16 bytes plus the
// tag pin all of it.
#[test]
fn password_chunks_match_an_independent_implementation() {
    let expected: [([u8; 16], [u8; 16]); 2] = [
        (
            [
                0xbe, 0x3b, 0xb9, 0x95, 0xa6, 0x4c, 0xc7, 0xe7, 0x9f, 0x2a, 0x4c, 0x7a, 0x82, 0xa5,
                0xe6, 0x93,
            ],
            [
                0x46, 0x35, 0x3c, 0xd8, 0xc7, 0x12, 0x57, 0xb3, 0x35, 0xca, 0xc5, 0x45, 0xd5, 0xd7,
                0x86, 0x01,
            ],
        ),
        (
            [
                0xad, 0x63, 0x6e, 0x2b, 0xc4, 0x44, 0x2c, 0xaa, 0x3e, 0xd0, 0x61, 0x03, 0xdd, 0xe2,
                0xc9, 0x3f,
            ],
            [
                0x37, 0x44, 0xd4, 0xea, 0xc7, 0xae, 0x43, 0x0f, 0xdf, 0x36, 0x75, 0x16, 0xb4, 0x30,
                0x4b, 0x8d,
            ],
        ),
    ];
    let plain = [0x42u8; PASSWORD_CIPHER_CHUNK_SZ];
    let mut cipher = PasswordCipher::new(
        &[0u8; 4 * PASSWORD_CIPHER_CHUNK_SZ],
        [7u8; PBKDF_KEY_SZ],
        [9u8; PASSWORD_NONCE_SZ],
    );
    for (counter, (head, tag)) in expected.iter().enumerate() {
        let result = password_encrypt_next_chunk(plain, cipher);
        let chunk = result.next_chunk;
        assert_eq!(&chunk[..16], head, "chunk {counter} ciphertext");
        assert_eq!(
            &chunk[PASSWORD_CIPHER_CHUNK_SZ..],
            tag,
            "chunk {counter} tag"
        );
        cipher = result.cipher;
    }
}

#[test]
fn password_cipher_roundtrips_across_sizes() {
    for len in [1usize, 100, 511, 512, 513, 1024, 2000] {
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 256) as u8).collect();
        let ciphertext = encrypt_all(&data, 0xA5);
        let recovered = decrypt_all(&ciphertext, len, 0xA5).expect("correct key must decrypt");
        assert_eq!(recovered, data, "password cipher round trip at {len} bytes");
    }
}

#[test]
fn ciphertext_does_not_contain_the_plaintext() {
    let data: Vec<u8> = (0..512).map(|i| (i % 256) as u8).collect();
    let ciphertext = encrypt_all(&data, 0x5A);
    assert!(
        !ciphertext.windows(64).any(|w| w == &data[..64]),
        "plaintext appears verbatim in the ciphertext"
    );
}

#[test]
fn size_accounting_is_self_consistent() {
    for len in [0u64, 1, 511, 512, 513, 1024, 5000] {
        let enc = to_encrypted_byte_size(len);
        assert_eq!(
            to_unencrypted_byte_size(enc),
            len,
            "size round trip failed at {len} plaintext bytes"
        );
    }
}

#[test]
fn wrong_key_returns_an_error_rather_than_aborting() {
    // This used to be #[should_panic]: the chunk decryptor ended in
    // .expect("Decryption failed"), which under panic = "abort" took down the
    // whole module on a wrong password.
    let data: Vec<u8> = (0..256).map(|i| (i % 256) as u8).collect();
    let ciphertext = encrypt_all(&data, 0x11);
    assert_eq!(
        decrypt_all(&ciphertext, data.len(), 0x22),
        Err(StatusCodeEnum::AuthFailed.into()),
        "a wrong key must be reported, not panicked on"
    );
}

#[test]
fn altered_ciphertext_is_rejected() {
    let data: Vec<u8> = (0..256).map(|i| (i % 256) as u8).collect();
    let mut ciphertext = encrypt_all(&data, 0x33);
    ciphertext[10] ^= 0x01;
    assert_eq!(
        decrypt_all(&ciphertext, data.len(), 0x33),
        Err(StatusCodeEnum::AuthFailed.into()),
        "a flipped ciphertext bit must fail authentication"
    );
}
