use crate::jws::Jws;

use super::compact::CompactErrors;

use super::compact::UnverifiedCompact;

impl Jws {
    /// A JWS to verify, as it came: nothing is read until its serialization is chosen, as when
    /// one is made. The key verifies last, and the `alg` is the one of its type, never the one the
    /// token says (RFC 8725 §3.1).
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .headers()
    ///     .kid("2026-12")
    ///     .payload(r#"{"iss":"https://issuer.example"}"#)
    ///     .sign(&key)?;
    ///
    /// let compact = Jws::verifier(&token).compact()?;
    ///
    /// // NOT authenticated: only to choose the key.
    /// assert_eq!(compact.header().kid(), Some("2026-12"));
    ///
    /// let jws = compact.verify(&key)?;
    ///
    /// assert_eq!(jws.payload(), br#"{"iss":"https://issuer.example"}"#);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verifier(token: &str) -> UnverifiedJws<'_> {
        UnverifiedJws(token)
    }
}

/// A JWS to verify, before its serialization is chosen: the token, untouched.
pub struct UnverifiedJws<'t>(&'t str);

impl<'t> UnverifiedJws<'t> {
    /// JWS Compact Serialization (RFC 7515 §7.1) with the payload inside:
    /// `header.payload.signature`. Read and checked in shape, NOT verified.
    pub fn compact(self) -> Result<UnverifiedCompact<'t>, CompactErrors> {
        UnverifiedCompact::read(self.0)
    }
}
