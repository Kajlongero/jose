use crate::base64url;

use crate::header::B64;

use crate::jws::Verifier;

use crate::jws::VerifiedJws;

use crate::jws::VerifiedHeader;

use crate::jws::VerificationErrors;

use crate::jwa::TypedSigningAlgorithm;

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
    pub fn header(&self) -> &UnverifiedHeader {
        &self.header
    }

    /// NOT authenticated: read it to choose the key and whether to verify.
    pub fn payload(&self) -> &UnverifiedPayload {
        &self.payload
    }

    /// The rules first, none needs the key: `crit` lists nothing but `b64`, and the `alg` of the
    /// token is the one of the type of the key (RFC 8725 §3.1). Then the signature, over the
    /// signing input as it came (RFC 7515 §5.2).
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJws, VerificationErrors>
    where
        V: Verifier,
    {
        if self.header.crit().iter().any(|name| name != B64) {
            return Err(VerificationErrors::CritNotUnderstood);
        }

        if self.header.alg() != V::Alg::ALG {
            return Err(VerificationErrors::AlgMismatch);
        }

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
