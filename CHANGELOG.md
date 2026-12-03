# Changelog

All notable changes to aloecrypt_core are recorded here.

Generated from `CHANGELOG.yaml`, which is the source of truth --
edit that file, then run `technoproj-changelog generate`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0] - unreleased

`v0.2.0`

An extism plugin, so the generated Python and TypeScript bindings have
something to call. Each export is generated from the schema alongside
the bindings, and the release ships the .wasm next to them.

### Added

- The `aloecrypt_plugin` crate (`plugin/`) and the `plugin` feature it
  enables: one extism export per binding call, built for
  wasm32-wasip1 and shipped as `aloecrypt_core_plugin_wasi.wasm`. A
  malformed request is answered `BadEncoding` with no payload.
- `MlDsa44Verifier` and `MlDsa87Verifier` now expose `verify` to the
  bindings; only the 65 verifier did before.
- The opt-in `xwing` feature: the X-Wing hybrid KEM (ML-KEM-768 plus
  X25519) as a Rust API in `aloecrypt_core::xwing`, tested against the
  draft's vectors. It is the crate's only classical code, off by
  default and not yet in the bindings. It adds about 7.4 KB of flash
  beside ML-KEM-768 on a Cortex-M33.

### Changed

- otpauth URIs are split by hand instead of by the `url` crate, which is
  gone. That was most of the OTP code: an OTP-only build drops from
  230 KB to 55 KB and the plugin from 507 KB to 294 KB. A URI with
  userinfo, a port or `.`/`..` path segments is now rejected rather than
  normalized; everything the old parser accepted otherwise parses to the
  same credential.
- Dependencies move off release candidates: argon2 0.6.0, blake2
  0.11.0, sha3 0.12, sha2 0.11.3. HMAC over SHA3-256 and Keccak-256
  now uses `hmac::SimpleHmac`, which sha3 0.12 requires; its output is
  identical and is now pinned against an independent implementation.

### Fixed

- The `--no-default-features` build needed a global allocator, though
  the minimal profile promises none. ml-kem, sha1, sha2, hmac and digest
  enabled `alloc` through their default features, and recovery hashed
  through a `Vec`. It now links with no allocator, and CI checks that.
- ml-kem 0.3.4 and ml-dsa 0.1.2 bring upstream's side-channel fixes:
  ml-kem no longer indexes a table by secret data when sampling, and
  ml-dsa fixes constant-time issues and returns an error instead of
  panicking when signing exhausts rejection sampling. Keys, signatures
  and ciphertexts are unchanged, and so is stack use.


## [0.1.0] - 2026-11-01

`v0.1.0`

The first release. A no_std post-quantum cryptography library: ML-DSA
signatures and ML-KEM key encapsulation, with the hashing, key
derivation, recovery and one-time-password pieces a consumer needs
around them. It builds with no_std and no host entropy source for
wasm32 and the Cortex-M targets, and every API is described by one
schema that also generates the Python and TypeScript bindings.

### Added

- ML-DSA-44/65/87 signing and verification, decomposed to bound peak stack for the RP2350.
- ML-KEM-512/768/1024 encapsulation.
- SHA-3 and SHAKE hashing, a seeded ChaCha RNG, and a password KDF (Argon2id) in a host profile and a stack-only embedded profile.
- Shamir secret sharing with BIP-39 and SLIP-39 encodings; the wordlists are opt-in features.
- HOTP and TOTP per RFC 4226 and RFC 6238, with otpauth URI parsing and writing.
- A document layer with armored transport, detached signatures and encrypt-to-recipient.
- Generated Python and TypeScript bindings. Every export returns a 2-byte status code ahead of its payload.

### Known issues

- Multi-recipient encryption and the struct-level canonical signing
  bytes guarantee are not built yet. Key material is not zeroized on
  drop.
- The `--no-default-features` build still needs a global allocator,
  pulled in by the `url` crate in OTP URI parsing, which is also most
  of the OTP code size (#3).
