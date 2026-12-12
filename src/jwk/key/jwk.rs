use std::fmt;

use crate::jwk::members::Kid;

use crate::jwk::members::KeyOps;

use crate::key::material::Duplicate;

use super::jwk_holds::JwkHolds;

/// One JWK in a mode. `Jwk<Public>`, `Jwk<Private>` and `Jwk<Secret>` are read and judged, and
/// bound to no algorithm.
///
/// ```
/// use kauthnz_jose::jwk::Jwk;
///
/// // RFC 8037 A.2.
/// let jwk = Jwk::read_public(br#"{"kty": "OKP", "crv": "Ed25519", "kid": "2026-11",
///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?;
///
/// assert_eq!(jwk.kid(), Some("2026-11"));
/// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
/// ```
///
/// `Debug` and `PartialEq` only where what it holds has them: a public one, never a private or a
/// secret one.
pub struct Jwk<M>
where
    M: JwkHolds,
{
    pub(in crate::jwk) kid: Option<Kid>,

    /// What it was declared to do, kept: its type says `alg` and `use`, not this.
    pub(in crate::jwk) key_ops: Option<KeyOps>,

    pub(in crate::jwk) held: M::Held,
}

impl<M> Jwk<M>
where
    M: JwkHolds,
{
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_ref().map(Kid::as_str)
    }
}

/// Only where what it holds is public: a secret is copied by [`Jwk::duplicate`].
impl<M> Clone for Jwk<M>
where
    M: JwkHolds,
    M::Held: Clone,
{
    fn clone(&self) -> Self {
        Self {
            held: self.held.clone(),

            kid: self.kid.clone(),
            key_ops: self.key_ops.clone(),
        }
    }
}

impl<M> Jwk<M>
where
    M: JwkHolds,
    M::Held: Duplicate,
{
    /// A copy of a private or secret key, asked for by name: nothing copies one without saying
    /// so. Each copy is wiped on drop, as the original is.
    ///
    /// ```
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let private = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?;
    ///
    /// let copy = private.duplicate();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    ///
    /// Not `Clone`:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let private = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?;
    ///
    /// let copy = private.clone();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    pub fn duplicate(&self) -> Self {
        Self {
            held: self.held.duplicate(),

            kid: self.kid.clone(),
            key_ops: self.key_ops.clone(),
        }
    }
}

/// Only where what it holds has it, as [`Clone`]: a secret is never printed.
impl<M> fmt::Debug for Jwk<M>
where
    M: JwkHolds,
    M::Held: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwk")
            .field("kid", &self.kid)
            .field("key_ops", &self.key_ops)
            .field("held", &self.held)
            .finish()
    }
}

impl<M> PartialEq for Jwk<M>
where
    M: JwkHolds,
    M::Held: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.kid == other.kid && self.key_ops == other.key_ops && self.held == other.held
    }
}

impl<M> Eq for Jwk<M>
where
    M: JwkHolds,
    M::Held: Eq,
{
}
