use std::fmt;

/// A well-formed JWS, but not of the mode you chose: its payload inside or not, and its `b64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeErrors {
    /// `header..signature`: the form of a detached payload (RFC 7515 Appendix F).
    DetachedPayload,

    /// `b64: false` with the payload inside. RFC 7797 §5.2 allows it; this library signs and reads
    /// an unencoded payload only detached.
    UnencodedPayload,
}

impl fmt::Display for ModeErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DetachedPayload => "the payload is detached, not in the token",

            Self::UnencodedPayload => "`b64` is false: an unencoded payload is read only detached",
        })
    }
}

impl std::error::Error for ModeErrors {}
