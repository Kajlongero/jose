use zeroize::Zeroizing;

use super::errors::OctKeyErrors;

use super::super::duplicate::Duplicate;

/// A symmetric secret: any bytes but none are a key; whether they are enough for an algorithm is
/// judged with the algorithm.
///
/// Without `Debug` on purpose: the secret is never printed. Not `Clone` either: copied only by
/// `Duplicate`, each copy wiped on drop.
pub struct OctSecretKey {
    k: Zeroizing<Vec<u8>>,
}

impl OctSecretKey {
    /// The bytes of the secret, kept in the buffer they came in, wiped on drop.
    pub(crate) fn from_bytes(k: Zeroizing<Vec<u8>>) -> Result<Self, OctKeyErrors> {
        if k.is_empty() {
            return Err(OctKeyErrors::Empty);
        }

        Ok(Self { k })
    }

    /// A secret of random bytes, generated for an algorithm that takes its size.
    pub(crate) fn generated(k: Zeroizing<Vec<u8>>) -> Self {
        Self { k }
    }

    /// For the MAC it keys; the bytes stay in this buffer, wiped on drop.
    pub(crate) fn secret(&self) -> &[u8] {
        &self.k
    }

    /// In bytes.
    pub(crate) fn len(&self) -> usize {
        self.k.len()
    }
}

impl Duplicate for OctSecretKey {
    fn duplicate(&self) -> Self {
        Self { k: self.k.clone() }
    }
}
