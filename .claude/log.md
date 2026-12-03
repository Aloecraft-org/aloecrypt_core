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
