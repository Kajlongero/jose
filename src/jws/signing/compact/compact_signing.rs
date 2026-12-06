use crate::jws::Signer;

use crate::jws::CompactJws;

use crate::base64url::encode;

use crate::jws::SigningErrors;

use crate::header::ProtectedHeader;

use crate::jwa::TypedSigningAlgorithm;

use crate::jws::signing::header_json::header_json;

use crate::jws::signing::signature_len::check_signature_len;

/// The last step of a compact JWS (RFC 7515 §7.1): the header and the payload are set, the key
/// signs.
pub struct CompactSigning {
    header: ProtectedHeader,

    payload: Vec<u8>,
}

impl CompactSigning {
    pub(crate) fn new(header: ProtectedHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    /// `header.payload.signature`, each in base64url, with the `alg` of the key in the header.
    /// Nothing is signed when the header or the payload is refused, and no token comes out with a
    /// signature its alg can not have.
    pub fn sign<S>(self, key: &S) -> Result<CompactJws, SigningErrors>
    where
        S: Signer,
    {
        let alg = S::Alg::ALG;

        let header = header_json(alg, &self.header)?;

        if self.payload.is_empty() {
            return Err(SigningErrors::EmptyPayload);
        }

        // JWS Signing Input (RFC 7515 §5.1), the token without its signature.
        let mut token = format!("{}.{}", encode(header.as_bytes()), encode(&self.payload));

        let signature = key.sign(token.as_bytes())?;

        check_signature_len(alg, &signature)?;

        token.push('.');

        token.push_str(&encode(&signature));

        Ok(token)
    }
}
