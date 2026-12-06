use crate::key::Key;

use crate::jwa::Ed25519;

use crate::key::Public;

use ed25519_dalek::Signature;

use super::sealed::Sealed;

use super::verifier::Verifier;

use super::verifier_errors::VerifierErrors;

/// Strict: besides an `S` not below the order of the group (RFC 8032 §5.1.7), an `R` of small
/// order is refused, so a signature can't be bent into another one that also verifies.
impl Verifier for Key<Public<Ed25519>> {
    type Alg = Ed25519;

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature =
            Signature::from_slice(signature).map_err(|_| VerifierErrors::InvalidSignature)?;

        self.held()
            .verifying_key()
            .verify_strict(signing_input, &signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

impl Sealed for Key<Public<Ed25519>> {}
