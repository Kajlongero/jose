use crate::base64url;

use crate::base64url::Base64DecodingErrors;

/// The payload carried inside a JWS, decoded, NOT authenticated: read it to decide whether to
/// verify and with which key (`iss`, `aud`), never to act on it. Once verified, these are exactly
/// the bytes that were signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedPayload(Vec<u8>);

impl UnverifiedPayload {
    /// The payload segment as it came, canonical base64url.
    pub(crate) fn read(encoded: &str) -> Result<Self, Base64DecodingErrors> {
        base64url::decode(encoded).map(Self)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}
