use crate::key::Key;

use crate::key::Private;

use crate::jwk::key::Jwk;

use crate::key::Generates;

use crate::jwk::members::Kid;

use super::errors::GenerateErrors;

use crate::jwk::key_types::Publishes;

use crate::jwk::thumbprint::Thumbprint;

impl<A> Jwk<Private<A>>
where
    Private<A>: Generates,
    Key<Private<A>>: Publishes,
{
    /// A new [`Key`] for `A`, its `kid` its thumbprint (RFC 7638); `with_kid` gives another.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let signer = Jwk::<Private<Es256>>::generate()?;
    ///
    /// assert_eq!(signer.kid(), Some(signer.thumbprint().to_string().as_str()));
    /// # Ok::<(), kauthnz_jose::jwk::GenerateErrors>(())
    /// ```
    ///
    /// Not RSA, whose size is chosen: [`generate_rsa`](Jwk::generate_rsa).
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwa::Rs256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let signer = Jwk::<Private<Rs256>>::generate()?;
    /// # Ok::<(), kauthnz_jose::jwk::GenerateErrors>(())
    /// ```
    pub fn generate() -> Result<Self, GenerateErrors> {
        let key = Key::generate()?;

        let kid = Kid::read(Thumbprint::of(&key).to_string())?;

        Ok(Self {
            held: key,

            kid: Some(kid),
            key_ops: None,
        })
    }
}
