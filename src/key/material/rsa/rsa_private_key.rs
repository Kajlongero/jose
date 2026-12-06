use rsa::BoxedUint;

use rsa::PrivateKey;

use zeroize::Zeroizing;

use crypto_bigint::CtEq;

use crypto_bigint::Resize;

use rsa::traits::PublicKeyParts;

use rsa::traits::PrivateKeyParts;

use super::key_rules;

use super::errors::RsaKeyErrors;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::rsa_public_key::RsaPublicKey;

use super::rsa_private_components::RsaPrivateComponents;

/// An RSA private key, every CRT component required, each checked to be of this key. Kept as the
/// key of the backend, which wipes it on drop.
///
/// `pub` for the same reason as [`RsaPublicKey`]. Without `Debug` on purpose. Not `Clone`
/// either: copied only by `Duplicate`, each copy wiped on drop.
pub struct RsaPrivateKey(PrivateKey);

impl RsaPrivateKey {
    /// The backend checks `d < n`, `n = p·q` with distinct primes and `d·e ≡ 1` modulo `p − 1`
    /// and `q − 1`, but computes `dp`, `dq` and `qi` itself instead of reading them: those given
    /// are compared with its own, in constant time. Each secret component no wider than `n`:
    /// trimming one would take a time that depends on it.
    pub(crate) fn from_components(
        components: RsaPrivateComponents<'_>,
    ) -> Result<Self, RsaKeyErrors> {
        let public = RsaPublicKey::from_components(components.n, components.e)?;

        let bits = public.precision()?;

        let int = |bytes: &[u8]| {
            BoxedUint::from_be_slice(bytes, bits)
                .map(Zeroizing::new)
                .map_err(|_| RsaKeyErrors::KeyMismatch)
        };

        let backend = public.public_key();

        let key = PrivateKey::from_components(
            backend.n().as_ref().clone(),
            backend.e().clone(),
            (*int(components.d)?).clone(),
            vec![(*int(components.p)?).clone(), (*int(components.q)?).clone()],
        )
        .map_err(|_| RsaKeyErrors::KeyMismatch)?;

        // `try_resize` and not `widen`, which panics on a precision below the current one.
        let to_bits = |value: Option<&BoxedUint>| {
            value
                .and_then(|value| value.try_resize(bits))
                .map(Zeroizing::new)
                .ok_or(RsaKeyErrors::KeyMismatch)
        };

        let expected_dp = to_bits(key.dp())?;

        let expected_dq = to_bits(key.dq())?;

        // Not `crt_coefficient`, whose copy is dropped unwiped.
        let qi = key.qinv().map(|qinv| Zeroizing::new(qinv.retrieve()));

        let expected_qi = to_bits(qi.as_deref())?;

        let matches = int(components.dp)?.ct_eq(&*expected_dp)
            & int(components.dq)?.ct_eq(&*expected_dq)
            & int(components.qi)?.ct_eq(&*expected_qi);

        if matches.to_bool() {
            Ok(Self(key))
        } else {
            Err(RsaKeyErrors::KeyMismatch)
        }
    }

    /// A key the backend generated, held to the rules a key read is held to: one rule for every
    /// key, whatever made it.
    pub(crate) fn generated(key: PrivateKey) -> Result<Self, RsaKeyErrors> {
        key_rules::modulus(&key.n_bytes())?;

        key_rules::public_exponent(&key.e_bytes())?;

        Ok(Self(key))
    }

    /// The private exponent (RFC 7518 §6.3.2.1).
    pub(crate) fn d(&self) -> Zeroizing<Vec<u8>> {
        Self::minimal(self.0.d())
    }

    /// The first prime factor (RFC 7518 §6.3.2.2), only of a key of two: with more, `p` and `q`
    /// alone are not the key (§6.3.2.7).
    pub(crate) fn p(&self) -> Option<Zeroizing<Vec<u8>>> {
        match self.0.primes() {
            [p, _] => Some(Self::minimal(p.as_ref())),
            _ => None,
        }
    }

    /// The second prime factor (RFC 7518 §6.3.2.3), the same.
    pub(crate) fn q(&self) -> Option<Zeroizing<Vec<u8>>> {
        match self.0.primes() {
            [_, q] => Some(Self::minimal(q.as_ref())),
            _ => None,
        }
    }

    /// The first factor CRT exponent (RFC 7518 §6.3.2.4).
    pub(crate) fn dp(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.0.dp().map(Self::minimal)
    }

    /// The second factor CRT exponent (RFC 7518 §6.3.2.5).
    pub(crate) fn dq(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.0.dq().map(Self::minimal)
    }

    /// The first CRT coefficient (RFC 7518 §6.3.2.6).
    pub(crate) fn qi(&self) -> Option<Zeroizing<Vec<u8>>> {
        // The one kept by the backend, not `crt_coefficient`, which indexes the primes.
        self.0
            .qinv()
            .map(|qinv| Self::minimal(&Zeroizing::new(qinv.retrieve())))
    }

    /// The key of the backend, for whoever signs with it: this type only keeps it valid.
    pub(crate) fn private_key(&self) -> &PrivateKey {
        &self.0
    }

    /// A secret integer as a Base64urlUInt (RFC 7518 §2): big endian, in the fewest octets, zero as
    /// one octet. Not `to_be_bytes_trimmed_vartime`, which drops its full copy unwiped.
    fn minimal(value: &BoxedUint) -> Zeroizing<Vec<u8>> {
        let full = Zeroizing::new(value.to_be_bytes());

        let start = full
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(full.len().saturating_sub(1));

        // One allocation of the exact size: a growing one frees copies of the secret unwiped.
        Zeroizing::new(full.get(start..).unwrap_or_default().to_vec())
    }
}

impl Duplicate for RsaPrivateKey {
    fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

/// The same key without its private components.
impl PublicSide for RsaPrivateKey {
    type Public = RsaPublicKey;

    fn public(&self) -> RsaPublicKey {
        RsaPublicKey::from_backend(self.0.to_public_key())
    }
}
