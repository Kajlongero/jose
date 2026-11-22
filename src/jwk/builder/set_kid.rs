use crate::key::Holds;

use super::jwk_builder::JwkBuilder;

impl<M> JwkBuilder<M>
where
    M: Holds,
{
    /// The `kid` of the JWK, judged when it is built by the rules of a read one. Set again, the
    /// last one is kept.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let builder = Jwk::from_key(Key::<Private<Ed25519>>::generate()?).set_kid("2026-11");
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn set_kid<K>(mut self, kid: K) -> Self
    where
        K: Into<String>,
    {
        self.kid = Some(kid.into());

        self
    }
}
