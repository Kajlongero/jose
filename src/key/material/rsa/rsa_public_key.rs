use rsa::BoxedUint;

use rsa::PublicKey;

use rsa::traits::PublicKeyParts;

use super::key_rules;

use super::errors::RsaKeyErrors;

/// An RSA public key: `n` from 2048 to 4096 bits, odd and not of RSALib (ROCA), `e` of 65537.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey(PublicKey);

impl RsaPublicKey {
    /// The modulus and the public exponent, big endian. These rules first, stricter than the
    /// backend's.
    pub(crate) fn from_components(n: &[u8], e: &[u8]) -> Result<Self, RsaKeyErrors> {
        key_rules::modulus(n)?;

        key_rules::public_exponent(e)?;

        PublicKey::new(
            BoxedUint::from_be_slice_vartime(n),
            BoxedUint::from_be_slice_vartime(e),
        )
        .map(Self)
        .map_err(|_| RsaKeyErrors::BackendRefused)
    }

    pub(super) fn from_backend(key: PublicKey) -> Self {
        Self(key)
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it valid.
    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.0
    }

    /// The modulus, big endian, leading zeros trimmed. Variable time, on a public value.
    pub(crate) fn n(&self) -> Box<[u8]> {
        self.0.n_bytes()
    }

    /// The public exponent, the same.
    pub(crate) fn e(&self) -> Box<[u8]> {
        self.0.e_bytes()
    }

    /// The precision every integer of this key is read with: the width of `n`, which is public,
    /// so that it never depends on the length of a secret.
    pub(super) fn precision(&self) -> Result<u32, RsaKeyErrors> {
        self.0
            .n_bytes()
            .len()
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or(RsaKeyErrors::TooLong)
    }
}
