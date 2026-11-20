use std::fmt;

use super::super::KeyErrors;

/// Why a key was not generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateErrors {
    /// The operating system gave no randomness.
    Rng,

    /// The material generated is one the key refuses. Refused rather than assumed to pass.
    Key(KeyErrors),
}

impl fmt::Display for GenerateErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("the operating system gave no randomness"),

            Self::Key(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GenerateErrors {}

impl From<KeyErrors> for GenerateErrors {
    fn from(error: KeyErrors) -> Self {
        Self::Key(error)
    }
}
