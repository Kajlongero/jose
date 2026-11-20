use std::fmt;

use super::super::KeyErrors;

use super::super::material::RsaKeyErrors;

/// Why a key was not generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateErrors {
    /// The operating system gave no randomness.
    Rng,

    /// The material generated is one the key refuses. Refused rather than assumed to pass.
    Key(KeyErrors),

    /// The RSA backend generated no key.
    RsaBackend,

    /// The RSA backend generated a key the rules of a read one refuse. Refused rather than
    /// assumed to pass.
    Rsa(RsaKeyErrors),
}

impl fmt::Display for GenerateErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("the operating system gave no randomness"),

            Self::Key(error) => error.fmt(f),

            Self::RsaBackend => f.write_str("the RSA backend generated no key"),

            Self::Rsa(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GenerateErrors {}

impl From<KeyErrors> for GenerateErrors {
    fn from(error: KeyErrors) -> Self {
        Self::Key(error)
    }
}

impl From<RsaKeyErrors> for GenerateErrors {
    fn from(error: RsaKeyErrors) -> Self {
        Self::Rsa(error)
    }
}
