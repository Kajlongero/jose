use std::fmt;

/// Why an AKP JWK was refused while its members were being read: how the key is written. Its
/// bytes are not judged here: which algorithms take them is decided by fit, and what they are
/// for one by the bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AkpErrors {
    /// A member that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding(&'static str),
}

impl fmt::Display for AkpErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(name) => write!(f, "{name} is not canonical base64url"),
        }
    }
}

impl std::error::Error for AkpErrors {}
