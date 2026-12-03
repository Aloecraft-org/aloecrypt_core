// src/xwing.rs
// License: Apache-2.0 (disclaimer at bottom of file)
//
// X-Wing hybrid KEM: ML-KEM-768 and X25519 under a SHA3-256 combiner
// (draft-connolly-cfrg-xwing-kem). Behind the opt-in `xwing` feature; it is
// the crate's one classical primitive, the exception recorded in DESIGN
// section 2, and the shared secret stays secure while either half holds.
//
// Not a schema export yet: `xwing` is off by default and the schema has no way
// to switch an export with a feature, so it would put X25519 into every
// binding and the plugin. The shape below mirrors the ML-KEM types so the
// schema entry is mechanical once the generators can gate one.
//
// Entry points:
//   XWingKeypair::from_seed(&XWingPrivateSeed) -> XWingKeypair
//   XWingKeypair::decapsulate(&XWingCipher) -> XWingSecret
//   XWingKeypair::get_encapsulator() -> XWingEncapsulator
//   XWingEncapsulator::from_public_key / try_from_public_key
//   XWingEncapsulator::encapsulate(XWingPrkSeed) -> AloecryptResult<XWingEncapsulatorResult>
//   XWingEncapsulator::address() -> AloecryptAddress
//
// Configurable values:
//   XWING_ADDRESS_DOMAIN: domain string for XWingEncapsulator::address.
//   Changing it changes every X-Wing address.

use x_wing::{
    Decapsulate, DecapsulationKey, Decapsulator, Encapsulate, EncapsulationKey, KeyExport,
};

use super::rng_api::{AloeRng, IAloeRng};
use crate::aloecrypt_api::{AloecryptAddress, AloecryptAddressable, StatusCodeEnum};
use crate::error::AloecryptResult;
use crate::hash::domain_hash;

pub const XWING_ADDRESS_DOMAIN: &str = "aloecrypt.address.xwing.v1";

pub const XWING_PRIVATE_SEED_SZ: usize = x_wing::DECAPSULATION_KEY_SIZE;
pub const XWING_PUBKEY_SZ: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub const XWING_CIPHER_SZ: usize = x_wing::CIPHERTEXT_SIZE;
pub const XWING_SECRET_SZ: usize = 32;
/// Seeds the AloeRng that draws X-Wing's 64 bytes of encapsulation
/// randomness, as `MlKemPrkSeed` does for ML-KEM.
pub const XWING_PRK_SEED_SZ: usize = 32;

pub type XWingPrivateSeed = [u8; XWING_PRIVATE_SEED_SZ];
pub type XWingPubkey = [u8; XWING_PUBKEY_SZ];
pub type XWingCipher = [u8; XWING_CIPHER_SZ];
pub type XWingSecret = [u8; XWING_SECRET_SZ];
pub type XWingPrkSeed = [u8; XWING_PRK_SEED_SZ];

/// The private seed is the whole X-Wing decapsulation key (the draft keeps
/// only the 32-byte seed and re-expands it on every use). Not `Copy` or
/// `Clone`, like every key-bearing type here (DESIGN section 15).
pub struct XWingKeypair {
    pub private_seed: XWingPrivateSeed,
    pub public_key: XWingPubkey,
}

/// Public key only, so `Copy` like the ML-KEM encapsulators.
#[derive(Clone, Copy)]
pub struct XWingEncapsulator {
    pub public_key: XWingPubkey,
}

/// Holds the shared secret, so not `Copy`.
pub struct XWingEncapsulatorResult {
    pub cipher: XWingCipher,
    pub secret: XWingSecret,
}

impl XWingKeypair {
    pub fn from_seed(seed: &XWingPrivateSeed) -> Self {
        let key = DecapsulationKey::from(*seed);
        Self {
            private_seed: *seed,
            public_key: key.encapsulation_key().to_bytes().into(),
        }
    }

    pub fn decapsulate(&self, cipher: &XWingCipher) -> XWingSecret {
        DecapsulationKey::from(self.private_seed)
            .decapsulate(cipher.into())
            .into()
    }

    pub fn get_encapsulator(&self) -> XWingEncapsulator {
        XWingEncapsulator {
            public_key: self.public_key,
        }
    }
}

impl XWingEncapsulator {
    // Parsed on every use, not once at construction: the field is public, so
    // no constructor can vouch for the key it holds. The parse applies FIPS
    // 203's encapsulation-key check to the ML-KEM half.
    fn _encapsulation_key(&self) -> AloecryptResult<EncapsulationKey> {
        EncapsulationKey::try_from(&self.public_key[..])
            .map_err(|_| StatusCodeEnum::BadEncoding.into())
    }

    pub fn from_public_key(public_key: &XWingPubkey) -> Self {
        Self {
            public_key: *public_key,
        }
    }

    /// `from_public_key` for bytes from outside: `BadEncoding` unless they
    /// parse, so a malformed key is refused where it enters.
    pub fn try_from_public_key(public_key: &XWingPubkey) -> AloecryptResult<Self> {
        let encapsulator = Self::from_public_key(public_key);
        encapsulator._encapsulation_key()?;
        Ok(encapsulator)
    }

    pub fn address(&self) -> AloecryptAddress {
        domain_hash(self.addressing_material(), XWING_ADDRESS_DOMAIN)
    }

    pub fn encapsulate(&self, prk: XWingPrkSeed) -> AloecryptResult<XWingEncapsulatorResult> {
        let key = self._encapsulation_key()?;
        let mut rng = AloeRng::new(prk);
        let (cipher, secret) = key.encapsulate_with_rng(&mut rng);
        Ok(XWingEncapsulatorResult {
            cipher: cipher.into(),
            secret: secret.into(),
        })
    }
}

impl AloecryptAddressable for XWingEncapsulator {
    fn addressing_material(&self) -> &[u8] {
        &self.public_key
    }
}

// Copyright Michael Godfrey 2026 | aloecraft.org <michael@aloecraft.org>
//
// Licensed under the Apache License, Version 2.0 (the License);
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
