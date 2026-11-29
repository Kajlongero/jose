use std::collections::HashSet;

use crate::header::extra::ExtraParamErrors;

use crate::header::errors::HeaderErrors;

use crate::header::constants::RESERVED_HEADER_PARAMS;
use crate::header::visible_ascii::is_visible_ascii;

/// What the caller puts in the protected header. `alg` is not here: it comes from the signer.
/// Neither are `b64` and its `crit` entry: they come from the serialization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProtectedHeader {
    pub(crate) typ: Option<&'static str>,

    pub(crate) cty: Option<&'static str>,

    pub(crate) kid: Option<String>,

    pub(crate) jku: Option<String>,

    pub(crate) x5u: Option<String>,

    /// DER certificates. Encoded with standard base64, not base64url (RFC 7515 §4.1.6).
    pub(crate) x5c: Option<Vec<Vec<u8>>>,

    pub(crate) x5t: Option<[u8; 20]>,

    pub(crate) x5t_s256: Option<[u8; 32]>,

    pub(crate) crit: Vec<&'static str>,

    /// A `Vec` and not a map, so that a repeated name is refused when signing instead of
    /// silently overwritten.
    pub(crate) extra: Vec<(&'static str, String)>,
}

impl ProtectedHeader {
    /// Every rule on what the caller set. `crit` needs none of its own: it only holds names
    /// pushed together with their `extra` entry. The error is the one of whoever signs: this
    /// module only knows the two owners of the rules.
    pub(crate) fn validate<E>(&self) -> Result<(), E>
    where
        E: From<HeaderErrors> + From<ExtraParamErrors>,
    {
        if self.kid.as_deref() == Some("") {
            return Err(HeaderErrors::InvalidParam("kid").into());
        }

        if self.jku.as_deref().is_some_and(|url| !is_https(url)) {
            return Err(HeaderErrors::InvalidParam("jku").into());
        }

        if self.x5u.as_deref().is_some_and(|url| !is_https(url)) {
            return Err(HeaderErrors::InvalidParam("x5u").into());
        }

        if let Some(chain) = &self.x5c
            && (chain.is_empty() || chain.iter().any(Vec::is_empty))
        {
            return Err(HeaderErrors::InvalidParam("x5c").into());
        }

        let mut seen = HashSet::with_capacity(self.extra.len());

        for &(name, _) in &self.extra {
            if name.is_empty() {
                return Err(ExtraParamErrors::EmptyName.into());
            }

            if !is_visible_ascii(name) {
                return Err(ExtraParamErrors::CharNotAllowedInName(name).into());
            }

            if RESERVED_HEADER_PARAMS.contains(&name) {
                return Err(ExtraParamErrors::Reserved(name).into());
            }

            if !seen.insert(name) {
                return Err(ExtraParamErrors::Duplicate(name).into());
            }
        }

        Ok(())
    }
}

/// Lowercase scheme only, and a host after it.
fn is_https(url: &str) -> bool {
    url.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty())
}
