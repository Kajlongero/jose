use std::ops::Deref;

use crate::base64url;

use crate::jws::Verifier;

use crate::jws::VerifiedJws;

use crate::jws::HeaderBuilder;

use crate::jws::VerifiedHeader;

use crate::jws::VerificationErrors;

use crate::jws::constants::MAX_TOKEN_LEN;

use crate::jws::verification::mode::ModeErrors;

use crate::jws::verification::unverified::UnverifiedHeader;

use crate::jws::verification::unverified::UnverifiedPayload;

use super::compact_errors::CompactErrors;

/// A compact JWS with its payload inside (RFC 7515 §7.1), read and checked in shape, NOT
/// verified.
#[derive(Debug)]
pub struct UnverifiedCompact<'t> {
    header: UnverifiedHeader,

    payload: UnverifiedPayload,

    /// Empty when the token has none: refused by every key, by its length.
    signature: Vec<u8>,

    /// `header.payload` as it came: what is verified (RFC 7515 §5.2), never encoded again.
    signing_input: &'t str,
}

impl<'t> UnverifiedCompact<'t> {
    pub(crate) fn read(token: &'t str) -> Result<Self, CompactErrors> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(CompactErrors::TokenTooLarge);
        }

        // Cut at the last dot, then at the first: nothing is indexed by position.
        let (signing_input, signature) = token.rsplit_once('.').ok_or(CompactErrors::NotCompact)?;

        let (header, payload) = signing_input
            .split_once('.')
            .ok_or(CompactErrors::NotCompact)?;

        if payload.contains('.') {
            return Err(CompactErrors::NotCompact);
        }

        let header = UnverifiedHeader::read(header)?;

        if payload.is_empty() {
            return Err(ModeErrors::DetachedPayload.into());
        }

        if !header.b64() {
            return Err(ModeErrors::UnencodedPayload.into());
        }

        Ok(Self {
            header,
            payload: UnverifiedPayload::read(payload)
                .map_err(|_| CompactErrors::PayloadNotBase64Url)?,
            signature: base64url::decode(signature)
                .map_err(|_| CompactErrors::SignatureNotBase64Url)?,
            signing_input,
        })
    }

    /// NOT authenticated: read it to choose the key and whether to verify.
    pub fn payload(&self) -> &UnverifiedPayload {
        &self.payload
    }

    /// Its header: to look at it, NOT authenticated, and to require of it `typ`, `cty` and the
    /// extensions of yours `crit` may list, before the key.
    pub fn headers(self) -> HeaderBuilder<Self> {
        HeaderBuilder::new(self)
    }

    /// The rules first, none needs the key: every name in `crit` understood (RFC 7515 §4.1.11),
    /// the `alg` of the token the one of the type of the key (RFC 8725 §3.1), and the `typ` and
    /// `cty` [`headers`](Self::headers) required, if any. Then the signature, over the signing
    /// input as it came (RFC 7515 §5.2).
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJws, VerificationErrors>
    where
        V: Verifier,
    {
        self.header.check::<V>()?;

        key.verify(self.signing_input.as_bytes(), &self.signature)?;

        Ok(VerifiedJws::new(
            VerifiedHeader::new(self.header),
            self.payload.into_bytes(),
        ))
    }

    #[cfg(test)]
    pub(super) fn signing_input(&self) -> &'t str {
        self.signing_input
    }

    #[cfg(test)]
    pub(super) fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The header of a compact JWS read, and what you require of it before the key. Its getters are
/// the ones of [`UnverifiedHeader`], through `Deref`.
impl<'t> HeaderBuilder<UnverifiedCompact<'t>> {
    /// An extension of yours that `crit` may list (RFC 7515 §4.1.11), checked when verifying
    /// once every name is known. `b64` needs no asking.
    ///
    /// The setters of signing do not exist here, so nothing looks required that is never checked:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jws::Jws;
    ///
    /// let _ = Jws::verifier("")
    ///     .compact()
    ///     .map(|compact| compact.headers().critical_param("policy", "p"));
    /// ```
    ///
    /// Nor this one when signing, where a name in `crit` comes with its parameter:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jws::Jws;
    ///
    /// let _ = Jws::signer().compact().headers().understands("policy");
    /// ```
    pub fn understands(self, name: &'static str) -> Self {
        self.with_crit(name)
    }

    /// As [`UnverifiedCompact::verify`], with what was required here.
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
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// use kauthnz_jose::jws::UnverifiedHeader;
    ///
    /// struct AccessToken;
    ///
    /// impl TokenType for AccessToken {
    ///     const TYP: &'static str = "at+jwt";
    /// }
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .headers()
    ///     .kid("2026-12")
    ///     .typ::<AccessToken>()
    ///     .payload("{}")
    ///     .sign(&key)?;
    ///
    /// // Whatever chooses the key gets the header as it came, before any signature.
    /// fn kid_of(header: &UnverifiedHeader) -> Option<&str> {
    ///     header.kid()
    /// }
    ///
    /// let headers = Jws::verifier(&token).compact()?.headers();
    ///
    /// assert_eq!(kid_of(&headers), Some("2026-12"));
    ///
    /// let jws = headers.typ::<AccessToken>().verify(&key)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJws, VerificationErrors>
    where
        V: Verifier,
    {
        let (expected, mut compact) = self.into_parts();

        compact.header.require(expected);

        compact.verify(key)
    }
}

/// The header as it came, NOT authenticated: `&headers` is an `&UnverifiedHeader`, to hand to
/// whatever chooses the key. `typ` and `cty` called on it are the requirements of
/// [`HeaderBuilder::typ`] and [`HeaderBuilder::cty`], never the getters.
impl<'t> Deref for HeaderBuilder<UnverifiedCompact<'t>> {
    type Target = UnverifiedHeader;

    fn deref(&self) -> &UnverifiedHeader {
        &self.target().header
    }
}
