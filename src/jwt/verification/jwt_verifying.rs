use std::ops::Deref;

use crate::jwt::Jwt;

use crate::jws::TokenType;

use crate::jws::Unverified;

use crate::jws::Extensions;

use crate::jwt::JwtBuilder;

use crate::jws::ContentType;

use crate::jws::UnverifiedHeader;

use crate::header::HeaderBuilder;

use crate::jws::UnverifiedCompact;

use crate::jws::HeaderRequirementErrors;

use super::claims_set::Claims;

use super::jwt_read_errors::JwtReadErrors;

/// The side of a JWT being opened: the token received, read at once and NOT authenticated. A
/// compact JWS, as RFC 7519 §3 makes every signed JWT, and its payload read as a claims set.
#[derive(Debug)]
pub struct Verifying<'t> {
    compact: UnverifiedCompact<'t>,

    claims: Claims<Unverified>,
}

impl Jwt {
    /// A JWT to verify, read at once: a compact JWS with its payload inside (RFC 7519 §1), and that
    /// payload a claims set. Nothing is authenticated yet; the key verifies last.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwt::Jwt;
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
    ///     .payload(r#"{"iss":"https://as.example"}"#)
    ///     .sign(&key)?;
    ///
    /// let jwt = Jwt::verifier(&token)?;
    ///
    /// // The issuer says whose keys, the `kid` which of them: both before any signature.
    /// assert_eq!(jwt.claims().iss().map(|iss| iss.as_str()), Some("https://as.example"));
    ///
    /// let headers = jwt.headers();
    ///
    /// assert_eq!(headers.kid(), Some("2026-12"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verifier(token: &str) -> Result<JwtBuilder<Verifying<'_>>, JwtReadErrors> {
        let compact = UnverifiedCompact::read(token)?;

        let claims = Claims::read(compact.payload().as_bytes())?;

        Ok(JwtBuilder::new(Verifying { compact, claims }))
    }
}

impl<'t> JwtBuilder<Verifying<'t>> {
    /// Its claims as they came, NOT authenticated: read them to choose the key and whether to
    /// verify (`iss`), never to act on them.
    pub fn claims(&self) -> &Claims<Unverified> {
        &self.side().claims
    }

    /// Its header: to look at it, NOT authenticated (`kid`), and to require of it `typ`, `cty` and
    /// the extensions it may list.
    ///
    /// The setters of signing do not exist here, so nothing looks required that is never checked:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// let _ = Jwt::verifier("").map(|jwt| jwt.headers().param("policy", "p"));
    /// ```
    pub fn headers(self) -> HeaderBuilder<Verifying<'t>> {
        HeaderBuilder::new(self.into_side())
    }
}

/// The JOSE header of the JWT, the one of the JWS it is (RFC 7519 §5), and what you require of it,
/// each checked in its own step, before the key.
impl<'t> HeaderBuilder<Verifying<'t>> {
    /// As in [`UnverifiedCompact`]: the token must carry the `typ` of `T`, checked here.
    pub fn typ<T>(self) -> Result<Self, HeaderRequirementErrors>
    where
        T: TokenType,
    {
        self.target().compact.header().check_typ::<T>()?;

        Ok(self)
    }

    /// As `typ`, for the `cty` of `C` (RFC 7515 §4.1.10).
    pub fn cty<C>(self) -> Result<Self, HeaderRequirementErrors>
    where
        C: ContentType,
    {
        self.target().compact.header().check_cty::<C>()?;

        Ok(self)
    }

    /// As in [`UnverifiedCompact`]: the extensions of yours `crit` may list, checked here. A JWT
    /// may carry them: its JOSE header follows the rules of the JWS it is (RFC 7519 §5).
    pub fn extensions<E>(mut self) -> Result<Self, HeaderRequirementErrors>
    where
        E: Extensions,
    {
        self.target_mut().compact.header_mut().understand::<E>()?;

        Ok(self)
    }
}

/// The header as it came, NOT authenticated: `&headers` is an `&UnverifiedHeader`, to hand to
/// whatever chooses the key. `typ` and `cty` called on it are the requirements above, never the
/// getters.
impl<'t> Deref for HeaderBuilder<Verifying<'t>> {
    type Target = UnverifiedHeader;

    fn deref(&self) -> &UnverifiedHeader {
        self.target().compact.header()
    }
}
