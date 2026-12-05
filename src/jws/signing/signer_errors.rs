use std::fmt;

/// Why a signer gave no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerErrors {
    /// The cryptographic library refused to sign. It says no more, on purpose: why it failed
    /// could tell something about the key.
    Backend,
}

impl fmt::Display for SignerErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend => f.write_str("the cryptographic backend refused to sign"),
        }
    }
}

impl std::error::Error for SignerErrors {}
