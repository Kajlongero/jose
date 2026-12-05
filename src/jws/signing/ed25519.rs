use crate::key::Key;

use crate::jwa::Ed25519;

use crate::key::Private;

use super::signer::Signer;

use ed25519_dalek::Signer as _;

use super::signer_errors::SignerErrors;

/// Ed25519 as RFC 8032 §5.1.6 signs: deterministic, the same input always gives the same
/// signature.
impl Signer for Key<Private<Ed25519>> {
    type Alg = Ed25519;

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}
