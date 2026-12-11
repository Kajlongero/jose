use std::marker::PhantomData;

use serde_json::Map;

use serde_json::Value;

use crate::jwt::JwtId;

use crate::jwt::Issuer;

use crate::jwt::Subject;

use crate::jwt::Audience;

use crate::jws::Unverified;

use crate::json::JsonErrors;

use crate::jwt::NumericDate;

use crate::jws::MAX_TOKEN_LEN;

use crate::json::parse_object_deep;

use super::expected::Expected;

use super::claims_read_errors::ClaimsReadErrors;

/// The claims set of a JWT (RFC 7519 §4), and `S` what is known of it: [`Unverified`] as it came,
/// NOT authenticated, read to choose the key and whether to verify (`iss`), never to act on it;
/// [`Verified`](crate::jws::Verified) once the signature over it is proven; [`Expected`] what
/// you expect of it, set while verifying.
///
/// Each registered claim with its type, and one of the wrong type, `null` included, refused:
/// never taken for absent. Every other member as it came, except one that is `null`: a claim with
/// no value is no claim.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims<S> {
    iss: Option<Issuer>,

    sub: Option<Subject>,

    aud: Option<Audience>,

    exp: Option<NumericDate>,

    nbf: Option<NumericDate>,

    iat: Option<NumericDate>,

    jti: Option<JwtId>,

    extra: Map<String, Value>,

    state: PhantomData<S>,
}

impl Claims<Unverified> {
    /// The payload of a compact JWS, never longer than its token. The registered claims are read
    /// in the order of RFC 7519 §4.1, so the first bad one is the one said.
    pub(crate) fn read(payload: &[u8]) -> Result<Self, ClaimsReadErrors> {
        let mut members =
            parse_object_deep(payload, MAX_TOKEN_LEN).map_err(|error| match error {
                JsonErrors::NotAnObject => ClaimsReadErrors::NotAnObject,

                JsonErrors::DuplicateMembers => ClaimsReadErrors::DuplicateClaims,

                JsonErrors::TooLarge | JsonErrors::Malformed => ClaimsReadErrors::NotJson,
            })?;

        let iss = members
            .remove("iss")
            .map(Issuer::read)
            .transpose()
            .map_err(ClaimsReadErrors::Iss)?;

        let sub = members
            .remove("sub")
            .map(Subject::read)
            .transpose()
            .map_err(ClaimsReadErrors::Sub)?;

        let aud = members
            .remove("aud")
            .map(Audience::read)
            .transpose()
            .map_err(ClaimsReadErrors::Aud)?;

        let exp = members
            .remove("exp")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Exp)?;

        let nbf = members
            .remove("nbf")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Nbf)?;

        let iat = members
            .remove("iat")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Iat)?;

        let jti = members
            .remove("jti")
            .map(JwtId::read)
            .transpose()
            .map_err(ClaimsReadErrors::Jti)?;

        Ok(Self {
            iss,
            sub,
            aud,
            exp,
            nbf,
            iat,
            jti,
            extra: members
                .into_iter()
                .filter(|(_, value)| !value.is_null())
                .collect(),
            state: PhantomData,
        })
    }
}

/// Only what verifying compares is ever set: `iat`, `jti` and the extra claims say something of
/// one token alone, and nothing can be expected of them before it comes.
impl Claims<Expected> {
    pub(crate) fn new() -> Self {
        Self {
            iss: None,
            sub: None,
            aud: None,
            exp: None,
            nbf: None,
            iat: None,
            jti: None,
            extra: Map::new(),
            state: PhantomData,
        }
    }

    pub(crate) fn issuer(&mut self, issuer: Issuer) {
        self.iss = Some(issuer);
    }

    pub(crate) fn subject(&mut self, subject: Subject) {
        self.sub = Some(subject);
    }

    pub(crate) fn audience(&mut self, audience: Audience) {
        self.aud = Some(audience);
    }

    /// The instant the token must be valid at: its `exp` after it, its `nbf` not after it.
    pub(crate) fn at(&mut self, now: NumericDate) {
        self.exp = Some(now);

        self.nbf = Some(now);
    }
}

impl<S> Claims<S> {
    pub fn iss(&self) -> Option<&Issuer> {
        self.iss.as_ref()
    }

    pub fn sub(&self) -> Option<&Subject> {
        self.sub.as_ref()
    }

    pub fn aud(&self) -> Option<&Audience> {
        self.aud.as_ref()
    }

    pub fn exp(&self) -> Option<NumericDate> {
        self.exp
    }

    pub fn nbf(&self) -> Option<NumericDate> {
        self.nbf
    }

    pub fn iat(&self) -> Option<NumericDate> {
        self.iat
    }

    pub fn jti(&self) -> Option<&JwtId> {
        self.jti.as_ref()
    }

    /// Every claim that is not one of RFC 7519 §4.1, as it came, without those that are `null`.
    pub fn extra(&self) -> &Map<String, Value> {
        &self.extra
    }
}
