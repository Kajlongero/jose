use super::sealed::Sealed;

/// What the protected header is being built for: `ForJws`, which ends in a payload, or
/// `ForJwt`, which ends in claims. Each side defines its marker and its step after the header;
/// this module knows neither. The header parameters are the same for both (RFC 7519 §5: the
/// JOSE Header of a JWT).
pub trait HeaderTarget: Sealed {}
