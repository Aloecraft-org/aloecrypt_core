# aloecrypt_core

<div align="center">

<img src="doc/icon.png" style="height:96px; width:96px;"/>

**Post-quantum cryptographic primitives with auto-generated language bindings**

[![GitHub](https://img.shields.io/badge/GitHub-%23121011.svg?logo=github&logoColor=white)](https://github.com/Aloecraft-org/aloecrypt_core)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Implements ML-KEM (FIPS 203), ML-DSA (FIPS 204), ChaCha20-Poly1305 password encryption, SHAKE-256 key derivation, and Keccak-256 hashing.
</div>

## Status

Mid-migration: `aloecrypt_core` is becoming `aloecrypt`, absorbing the identity
and session concepts from the original `aloecrypt` repository. See
[`doc/DESIGN.md`](doc/DESIGN.md) for settled decisions, known gaps and what is
next, and [`CLAUDE.md`](CLAUDE.md) for build invariants.

## Structure

```
config/api_core.json   Schema driving all code generation
build.rs               Generates src/api_core.rs at compile time (Rust types, traits, consts)
generator/gen_py.py    Generates Python bindings from the same schema
generator/gen_ts.py    Generates TypeScript bindings from the same schema
src/
  lib.rs               no_std library; includes generated api_core.rs
  mldsa.rs             ML-DSA 44/65/87 signing and verification
  mlkem.rs             ML-KEM 512/768/1024 encapsulation/decapsulation
  password.rs          ChaCha20-Poly1305 chunked encryption
  pkdf.rs              Argon2id password key derivation
  otp.rs               HOTP/TOTP credentials and otpauth URIs
  plugin/pqc.rs        Flat seed-and-bytes ML-DSA/ML-KEM wrappers
  plugin/wire.rs       Extism wire format (the `plugin` feature)
plugin/                The extism plugin crate (aloecrypt_plugin.wasm)
  rng.rs               ChaCha20-based CSPRNG (AloeRng)
  hash.rs              Keccak-256 hash and HMAC
src/bin/align.rs       Integration smoke test (requires std)
```

The `no_std` + `no_main` attributes on `lib.rs` are intentional -- the library targets WASM/WASI. The `align.rs` binary links against std and is not part of the published crate surface.

## Codegen pipeline

`api_core.json` is the single source of truth. It defines namespaces, constants, byte-alias types, structs, traits, and function signatures in a language-neutral schema.

- `build.rs` reads the schema at compile time and emits `api_core.rs`, which contains the Rust modules, types, and trait definitions the `src/` implementations depend on.
- `generator/gen_py.py` reads the same schema and emits Python dataclasses, ABC trait classes, wire-format pack/unpack helpers, and Extism call wrappers.
- `generator/gen_ts.py` emits the TypeScript equivalent: classes with `toBytes`/`fromBytes`, trait interfaces, and async Extism call wrappers.

To regenerate the Python and TypeScript bindings:

```sh
make generate
```

Output is written to `.generated/gen_py/aloecrypt_core.py` and `.generated/gen_ts/aloecrypt_core.ts`.

## Build

`build.rs` merges the schema and generates the Rust API, so a clean checkout
builds with no preparatory step:

```sh
cargo build --lib
cargo test
cargo build --lib --target wasm32-wasip2 --no-default-features
cargo build --lib --target thumbv8m.main-none-eabihf --no-default-features
```

Features: `slip39_words` and `bip39_words` add the mnemonic wordlists (the
recovery arithmetic works without them), and `host_rng` pulls in `getrandom` for
the example binaries. All are opt-out; `--no-default-features` builds for every
supported target. `xwing` is opt-in: it adds the X-Wing hybrid KEM (ML-KEM-768
plus X25519), the crate's only classical code.

## Extism plugin

The Python and TypeScript bindings call an extism plugin. Build it, or take
`aloecrypt_core_plugin_wasi.wasm` from a release:

```sh
make plugin    # target/wasm32-wasip1/release/aloecrypt_plugin.wasm
```

From Python, with `pip install extism` and the generated bindings:

```python
import aloecrypt_core as ac

ac._Plugin.configure("aloecrypt_plugin.wasm")
kp = ac.MlDsa65Keypair.from_seed(bytes(32))
sig = kp.sign(b"hello")
assert kp.get_verifier().verify(b"hello", sig)
```

## Wire format

All plugin calls use a packed binary wire format. Parameters are concatenated as little-endian bytes. Variable-length parameters (`&[u8]`, `&str`) are prefixed with a `u32` LE length. Instance methods prepend the serialized struct before the parameters. Every reply starts with a 2-byte LE status code; the payload follows only when it is `Ok`.

Export naming:
- Instance/static trait methods: `{namespace}___{struct_lower}__{fn_name}`
- Standalone functions: `{namespace}___{fn_name}`

## Algorithms

| Primitive | Standard | Variants |
|-----------|----------|---------|
| ML-KEM | FIPS 203 | 512, 768, 1024 |
| ML-DSA | FIPS 204 | 44, 65, 87 |
| Symmetric encryption | ChaCha20-Poly1305 | -- |
| KDF | SHAKE-256 | -- |
| Hash / HMAC | Keccak-256 | -- |
| CSPRNG | ChaCha20 | stream-partitioned via AloeRng |

## License

Apache-2.0. Copyright Michael Godfrey [2026] | aloecraft.org [michael@aloecraft.org]