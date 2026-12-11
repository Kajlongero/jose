mod rsa;

mod hmac;

mod mode;

mod ecdsa;

mod trust;

mod sealed;

#[cfg(feature = "ml-dsa")]
mod ml_dsa;

mod compact;

mod ed25519;

mod verifier;

mod verified;

mod unverified;

mod unverified_jws;

mod compact_errors;

mod verifier_errors;

mod compact_segments;

mod compact_detached;

mod unencoded_detached;

mod verification_errors;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[cfg(feature = "ml-dsa")]
mod ml_dsa_tests;

pub use trust::Verified;

pub use mode::ModeErrors;

pub use trust::Unverified;

pub use verifier::Verifier;

pub use verified::VerifiedJws;

pub use verified::VerifiedHeader;

pub use compact::UnverifiedCompact;

pub use unverified::UnverifiedHeader;

pub use unverified_jws::UnverifiedJws;

pub use unverified::UnverifiedPayload;

pub use compact_errors::CompactErrors;

pub use verifier_errors::VerifierErrors;

pub use unverified::HeaderRequirementErrors;

pub use verification_errors::VerificationErrors;

pub use compact_detached::UnverifiedCompactDetached;

pub use unencoded_detached::UnverifiedUnencodedDetached;
