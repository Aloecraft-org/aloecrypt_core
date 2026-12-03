# Log

Append only. One entry per run: plan, what was done, what was learned,
what is next.

## 2026-12-03 claude/project-thread-gk4qrh: RustCrypto updates

Plan (owner asked in the project thread for points 1-4 of the 2026-12-02
RustCrypto review, plus X-Wing):
1. `claude/project-thread-gk4qrh`: ml-kem 0.3.4, ml-dsa 0.1.2, sha3 0.12
   (Hmac -> SimpleHmac), argon2 0.6.0, blake2 0.11.0, sha2 0.11.3, keccak
   0.2.2. Pin HMAC-Keccak and SHA3/Keccak TOTP against an independent
   implementation first.
2. `claude/project-thread-gk4qrh-2`, on top of 1: chacha20poly1305 0.11.
3. `claude/project-thread-gk4qrh-3`, from main: X-Wing behind an opt-in
   feature. It breaks the post-quantum-only invariant, so the PR records the
   owner's exception in CLAUDE.md and DESIGN, and reports flash and stack.

Note: roadmap.md is still at I0 Seed; this run follows the owner's direct
request, as earlier code PRs did.

Step 1 done: wire output (ML-DSA 44/65/87 keys and signatures, ML-KEM-768
keys, ciphertext and secret) byte-identical to main for fixed seeds; stack
unchanged within 1 KB; local mirror of the Rust CI jobs green.

Step 2 done: PR #19 (chacha20poly1305 0.11, stacked on #18). 0.11 makes the
cipher's key wipe opt-in; enabled its `zeroize` feature to keep it.

Step 3: X-Wing on `claude/project-thread-gk4qrh-3`, stacked on #18 because
x-wing needs sha3 0.12. Learned: x-wing 0.1.1's `zeroize` feature takes
`zeroize` with default features (alloc), so it is left off; the noalloc guard
catches it if turned on. Flash on thumbv8m: X-Wing +7.4 KB beside ML-KEM-768.
Stack (x86-64): X-Wing ~66 KB; ML-KEM-768 probe rises 47 -> 52 KB with the
feature on. Measurement crate lived in the session scratchpad only.
Next: schema support for feature-gated exports, if the owner wants X-Wing on
the wire.
