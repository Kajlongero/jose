use zeroize::Zeroizing;

use elliptic_curve::PublicKey;

use elliptic_curve::SecretKey;

use elliptic_curve::FieldBytes;

use elliptic_curve::CurveArithmetic;

use super::errors::EcCurveErrors;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::ec_curve_public_key::EcCurvePublicKey;

/// A private key of curve `C` with its public key, `public` checked to be the one of `d`: what a
/// key bound to the algorithm of `C` signs with. Both share `C`, so they can't be of different
/// curves.
///
/// `pub` for the same reason as [`EcCurvePublicKey`]. Without `Debug` on purpose: `d` is never
/// printed. Not `Clone` either: copied only by `Duplicate`, each copy wiped on drop.
pub struct EcCurvePrivateKey<C>
where
    C: CurveArithmetic,
{
    d: SecretKey<C>,

    public: PublicKey<C>,
}

impl<C> EcCurvePrivateKey<C>
where
    C: CurveArithmetic,
{
    /// A scalar with the point it came with, refused unless the scalar is from 1 to the order
    /// minus 1, the point is on the curve, and the point is the public key of the scalar.
    pub(crate) fn from_bytes(
        x: &FieldBytes<C>,
        y: &FieldBytes<C>,
        d: &FieldBytes<C>,
    ) -> Result<Self, EcCurveErrors> {
        let public = EcCurvePublicKey::<C>::from_coordinates(x, y)?;

        let d = SecretKey::<C>::from_bytes(d).map_err(|_| EcCurveErrors::InvalidSecret)?;

        let key = Self::from_secret(d);

        if key.public() != public {
            return Err(EcCurveErrors::KeyMismatch);
        }

        Ok(key)
    }

    /// A key from a secret the backend generated: its public key derived from it.
    pub(crate) fn from_secret(d: SecretKey<C>) -> Self {
        let public = d.public_key();

        Self { d, public }
    }

    /// The scalar, the full size of the field (RFC 7518 §6.2.2.1), wiped on drop.
    pub(crate) fn d(&self) -> Zeroizing<FieldBytes<C>> {
        Zeroizing::new(self.d.to_bytes())
    }

    /// The key of the backend, for whoever signs with it: this type only keeps it valid.
    pub(crate) fn secret_key(&self) -> &SecretKey<C> {
        &self.d
    }
}

impl<C> Duplicate for EcCurvePrivateKey<C>
where
    C: CurveArithmetic,
{
    fn duplicate(&self) -> Self {
        Self {
            d: self.d.clone(),
            public: self.public,
        }
    }
}

/// The same key without `d`.
impl<C> PublicSide for EcCurvePrivateKey<C>
where
    C: CurveArithmetic,
{
    type Public = EcCurvePublicKey<C>;

    fn public(&self) -> EcCurvePublicKey<C> {
        EcCurvePublicKey::from_backend(self.public)
    }
}
