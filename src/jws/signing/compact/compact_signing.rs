use crate::jws::Signer;

use crate::jws::CompactJws;

use crate::jws::SigningErrors;

use crate::header::ProtectedHeader;

use crate::jws::signing::signed_parts::SignedParts;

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
        // `header..signature` is the form of a detached one (RFC 7515 Appendix F).
        if self.payload.is_empty() {
            return Err(SigningErrors::EmptyPayload);
        }

        let signed = SignedParts::sign(&self.header, &self.payload, key)?;

        Ok(format!(
            "{}.{}.{}",
            signed.header, signed.payload, signed.signature
        ))
    }
}
