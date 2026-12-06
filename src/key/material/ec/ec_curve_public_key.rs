use elliptic_curve::PublicKey;

use elliptic_curve::FieldBytes;

use elliptic_curve::CurveArithmetic;

use elliptic_curve::point::AffineCoordinates;

use super::errors::EcCurveErrors;

/// A point of curve `C`, checked to be on it: what a key bound to the algorithm of `C` verifies
/// with. `C` is fixed by the type, so a key of one curve can't be held as another.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcCurvePublicKey<C>(PublicKey<C>)
where
    C: CurveArithmetic;

impl<C> EcCurvePublicKey<C>
where
    C: CurveArithmetic,
{
    /// The affine coordinates of a point, each the size of the field, refused unless the point
    /// is on the curve.
    pub(crate) fn from_coordinates(
        x: &FieldBytes<C>,
        y: &FieldBytes<C>,
    ) -> Result<Self, EcCurveErrors> {
        // `from_coordinates` refuses a coordinate at or above the prime, and a point that doesn't
        // satisfy the equation of the curve. The identity has no `(x, y)`, so it can't be written.
        let point = C::AffinePoint::from_coordinates(x, y)
            .into_option()
            .ok_or(EcCurveErrors::NotOnCurve)?;

        PublicKey::from_affine(point)
            .map(Self)
            .map_err(|_| EcCurveErrors::NotOnCurve)
    }

    /// One the private key already holds, checked when it was made.
    pub(super) fn from_backend(key: PublicKey<C>) -> Self {
        Self(key)
    }

    /// The affine `x`, the full size of the field: a field element, never a trimmed integer.
    pub(crate) fn x(&self) -> FieldBytes<C> {
        self.0.as_affine().x()
    }

    /// The affine `y`, the same.
    pub(crate) fn y(&self) -> FieldBytes<C> {
        self.0.as_affine().y()
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it valid.
    pub(crate) fn public_key(&self) -> &PublicKey<C> {
        &self.0
    }
}
