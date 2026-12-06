use std::fmt;

use super::verifier_errors::VerifierErrors;

/// Why a JWS read in shape was not verified. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationErrors {
    /// The `alg` of the token is not the one of your key: the token never picks how it is
    /// checked (RFC 8725 §3.1).
    AlgMismatch,

    /// `crit` lists an extension that is neither `b64`, the one this library processes, nor one
    /// passed to `understands` (RFC 7515 §4.1.11).
    CritNotUnderstood,

    /// `typ` was asked for and the token has none.
    TypMissing,

    /// Not the `typ` asked for, with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.9).
    TypMismatch,

    /// `cty` was asked for and the token has none.
    CtyMissing,

    /// Not the `cty` asked for, with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.10).
    CtyMismatch,

    Verifier(VerifierErrors),
}

impl fmt::Display for VerificationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verifier(error) => error.fmt(f),

            Self::TypMissing => f.write_str("`typ` is missing"),

            Self::CtyMissing => f.write_str("`cty` is missing"),

            Self::TypMismatch => f.write_str("`typ` is not the expected one"),

            Self::CtyMismatch => f.write_str("`cty` is not the expected one"),

            Self::AlgMismatch => f.write_str("`alg` is not the one of the key"),

            Self::CritNotUnderstood => {
                f.write_str("`crit` lists an extension that is not understood")
            }
        }
    }
}

impl std::error::Error for VerificationErrors {}

impl From<VerifierErrors> for VerificationErrors {
    fn from(error: VerifierErrors) -> Self {
        Self::Verifier(error)
    }
}
