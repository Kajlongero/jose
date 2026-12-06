use crate::header::typ::TokenType;

use crate::header::cty::ContentType;

use crate::header::targets::HeaderTarget;

use crate::header::protected_header::ProtectedHeader;

use crate::header::media_type::is_media_type;

/// The protected header: the one being made when signing, every parameter but `alg`, which comes
/// from the key; the one required when verifying. `D` is what comes after it.
pub struct HeaderBuilder<D> {
    header: ProtectedHeader,

    target: D,
}

/// Signing only: a target that verifies does not implement [`HeaderTarget`].
impl<D> HeaderBuilder<D>
where
    D: HeaderTarget,
{
    /// The `kid` of the header, by the rules of a JWK's own, checked when signing: the same ones
    /// the `kid` of a token is read by. A hint to find the key, never enough by itself to choose
    /// it (RFC 7515 §4.1.4).
    pub fn kid<K>(mut self, kid: K) -> HeaderBuilder<D>
    where
        K: Into<String>,
    {
        self.header.kid = Some(kid.into());

        self
    }

    /// Must be `https` (RFC 7515 §4.1.2).
    pub fn jku<U>(mut self, url: U) -> HeaderBuilder<D>
    where
        U: Into<String>,
    {
        self.header.jku = Some(url.into());

        self
    }

    /// Must be `https` (RFC 7515 §4.1.5).
    pub fn x5u<U>(mut self, url: U) -> HeaderBuilder<D>
    where
        U: Into<String>,
    {
        self.header.x5u = Some(url.into());

        self
    }

    /// DER certificates, the one holding the signing key first (RFC 7515 §4.1.6).
    pub fn x5c(mut self, chain: Vec<Vec<u8>>) -> HeaderBuilder<D> {
        self.header.x5c = Some(chain);

        self
    }

    /// SHA-1 of the DER certificate (RFC 7515 §4.1.7).
    pub fn x5t(mut self, thumbprint: &[u8; 20]) -> HeaderBuilder<D> {
        self.header.x5t = Some(*thumbprint);

        self
    }

    /// SHA-256 of the DER certificate (RFC 7515 §4.1.8).
    pub fn x5t_s256(mut self, thumbprint: &[u8; 32]) -> HeaderBuilder<D> {
        self.header.x5t_s256 = Some(*thumbprint);

        self
    }

    /// A header parameter of your own. A registered name, an empty one or a repeated one is
    /// refused when signing.
    pub fn param<V>(mut self, name: &'static str, value: V) -> HeaderBuilder<D>
    where
        V: Into<String>,
    {
        self.header.extra.push((name, Into::into(value)));

        self
    }

    /// Like [`param`](Self::param), and also listed in `crit`: a recipient that does not
    /// understand it must reject the JWS (RFC 7515 §4.1.11).
    pub fn critical_param<V>(mut self, name: &'static str, value: V) -> HeaderBuilder<D>
    where
        V: Into<String>,
    {
        self.header.crit.push(name);

        self.param(name, value)
    }
}

/// Both sides: what the token carries when signing, what it must carry when verifying.
impl<D> HeaderBuilder<D> {
    /// When verifying, the token must carry it: with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.9), and a token without one is refused.
    ///
    /// `T::TYP` must be a media type, or the crate that calls this does not build. `cargo
    /// check` does not catch it; `cargo build` and `cargo test` do.
    ///
    /// ```
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// struct AccessToken;
    ///
    /// impl TokenType for AccessToken {
    ///     const TYP: &'static str = "at+jwt";
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().typ::<AccessToken>();
    /// ```
    ///
    /// ```compile_fail,E0080
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// struct Bad;
    ///
    /// impl TokenType for Bad {
    ///     const TYP: &'static str = "at jwt";
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().typ::<Bad>();
    /// ```
    pub fn typ<T>(mut self) -> HeaderBuilder<D>
    where
        T: TokenType,
    {
        const { assert!(is_media_type(T::TYP), "TokenType::TYP is not a media type") };

        self.header.typ = Some(T::TYP);

        self
    }

    /// As [`typ`](Self::typ), for `cty` (RFC 7515 §4.1.10), with the same check on `C::CTY`.
    ///
    /// ```compile_fail,E0080
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::ContentType;
    ///
    /// struct Bad;
    ///
    /// impl ContentType for Bad {
    ///     const CTY: &'static str = "";
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().cty::<Bad>();
    /// ```
    pub fn cty<C>(mut self) -> HeaderBuilder<D>
    where
        C: ContentType,
    {
        const {
            assert!(
                is_media_type(C::CTY),
                "ContentType::CTY is not a media type"
            )
        };

        self.header.cty = Some(C::CTY);

        self
    }
}

impl<D> HeaderBuilder<D> {
    pub(crate) fn new(target: D) -> Self {
        Self {
            header: ProtectedHeader::default(),

            target,
        }
    }

    /// For a target that holds what was received: its getters read it.
    pub(crate) fn target(&self) -> &D {
        &self.target
    }

    /// `name` in `crit` with no parameter of its own: only for a target that verifies, where
    /// `crit` holds the names understood.
    pub(crate) fn with_crit(mut self, name: &'static str) -> Self {
        self.header.crit.push(name);

        self
    }

    pub(crate) fn into_header(self) -> ProtectedHeader {
        self.header
    }

    pub(crate) fn into_parts(self) -> (ProtectedHeader, D) {
        (self.header, self.target)
    }
}

#[cfg(test)]
mod tests {
    use crate::header::targets::Sealed as HeaderTargetSealed;

    use crate::header::typ::TokenType;

    use crate::header::cty::ContentType;

    use super::*;

    /// A target of the tests' own, so the builder is tested without either side.
    #[derive(Debug)]
    struct ForTests;

    impl HeaderTargetSealed for ForTests {}

    impl HeaderTarget for ForTests {}

    fn headers() -> HeaderBuilder<ForTests> {
        HeaderBuilder::new(ForTests)
    }

    struct AccessToken;

    impl TokenType for AccessToken {
        const TYP: &'static str = "at+jwt";
    }

    struct NestedJwt;

    impl ContentType for NestedJwt {
        const CTY: &'static str = "JWT";
    }

    #[test]
    fn typ_and_cty_come_from_the_marker_types() {
        let header = headers().typ::<AccessToken>().cty::<NestedJwt>().header;

        assert_eq!(header.typ, Some("at+jwt"));
        assert_eq!(header.cty, Some("JWT"));
    }

    #[test]
    fn every_setter_lands_in_its_field() {
        let header = headers()
            .kid("k1")
            .jku("https://example.com/jwks")
            .x5u("https://example.com/cert")
            .x5c(vec![vec![1, 2], vec![3]])
            .x5t(&[4; 20])
            .x5t_s256(&[5; 32])
            .header;

        assert_eq!(header.kid.as_deref(), Some("k1"));
        assert_eq!(header.jku.as_deref(), Some("https://example.com/jwks"));
        assert_eq!(header.x5u.as_deref(), Some("https://example.com/cert"));
        assert_eq!(header.x5c, Some(vec![vec![1, 2], vec![3]]));
        assert_eq!(header.x5t, Some([4; 20]));
        assert_eq!(header.x5t_s256, Some([5; 32]));
    }

    #[test]
    fn a_repeated_param_is_kept_so_that_signing_can_refuse_it() {
        let header = headers().param("tenant", "a").param("tenant", "b").header;

        assert_eq!(
            header.extra,
            [("tenant", "a".to_owned()), ("tenant", "b".to_owned())]
        );
        assert!(header.crit.is_empty());
    }

    #[test]
    fn critical_param_is_also_listed_in_crit() {
        let header = headers()
            .param("tenant", "acme")
            .critical_param("policy", "strict")
            .header;

        assert_eq!(
            header.extra,
            [
                ("tenant", "acme".to_owned()),
                ("policy", "strict".to_owned())
            ]
        );
        assert_eq!(header.crit, ["policy"]);
    }
}
