use crate::base64url::encode;

use crate::header::ProtectedHeader;

use crate::jwa::TypedSigningAlgorithm;

use super::signer::Signer;

use super::header_json::header_json;

use super::signing_errors::SigningErrors;

use super::signature_len::check_signature_len;

/// A JWS signed, each part in base64url: the protected header with the `alg` of the key, the
/// payload, and the signature over both. Each serialization puts together the parts it carries.
pub(crate) struct SignedParts {
    pub(crate) header: String,

    pub(crate) payload: String,

    pub(crate) signature: String,
}

impl SignedParts {
    /// Nothing is signed when the header is refused, and no signature comes out that its alg can
    /// not have.
    pub(crate) fn sign<S>(
        header: &ProtectedHeader,
        payload: &[u8],
        key: &S,
    ) -> Result<Self, SigningErrors>
    where
        S: Signer,
    {
        let alg = S::Alg::ALG;

        let header = encode(header_json(alg, header)?.as_bytes());

        let payload = encode(payload);

        // JWS Signing Input (RFC 7515 §5.1).
        let signature = key.sign(format!("{header}.{payload}").as_bytes())?;

        check_signature_len(alg, &signature)?;

        Ok(Self {
            header,
            payload,
            signature: encode(&signature),
        })
    }
}
