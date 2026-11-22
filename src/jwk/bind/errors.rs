use std::fmt;

/// Why a JWK was not bound to an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindErrors {
    /// Bound by its own word, but it declares no `alg`: nothing is guessed from its candidates.
    NoAlg,

    /// The algorithm is in the registry, but this library does not implement it yet.
    Unsupported,

    /// The algorithm is not one of the key: what it is or what it declared does not let it.
    NotACandidate,

    /// The algorithm is one of the key, but its material is not of that algorithm. Refused
    /// rather than assumed impossible.
    MaterialAndCandidates,
}

impl fmt::Display for BindErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAlg => f.write_str("the key declares no alg to be bound to"),

            Self::Unsupported => f.write_str("this library does not implement the algorithm yet"),

            Self::NotACandidate => f.write_str("the key does not take the algorithm"),

            Self::MaterialAndCandidates => {
                f.write_str("the key takes the algorithm but its material is not of it")
            }
        }
    }
}

impl std::error::Error for BindErrors {}
