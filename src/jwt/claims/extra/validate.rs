use std::borrow::Cow;

use std::collections::HashSet;

use serde_json::Value;

use super::claim_name::ClaimName;

use crate::header::is_visible_ascii;

use super::errors::ExtraClaimErrors;

use super::constants::MAX_CLAIM_DEPTH;

use crate::jwt::claims::constants::REGISTERED_CLAIMS;

/// Every rule on the extra claims, on the values as they will be signed. A `null` inside a value
/// is left alone: only a claim that is `null` has no value.
pub(crate) fn validate(extra: &[(Cow<'static, str>, Value)]) -> Result<(), ExtraClaimErrors> {
    let mut seen = HashSet::with_capacity(extra.len());

    for (name, value) in extra {
        let label = ClaimName::of(name);

        if name.is_empty() {
            return Err(ExtraClaimErrors::EmptyName);
        }

        if !is_visible_ascii(name) {
            return Err(ExtraClaimErrors::CharNotAllowedInName(label));
        }

        if REGISTERED_CLAIMS.contains(&name.as_ref()) {
            return Err(ExtraClaimErrors::Registered(label));
        }

        if !seen.insert(name.as_ref()) {
            return Err(ExtraClaimErrors::Duplicate(label));
        }

        if value.is_null() {
            return Err(ExtraClaimErrors::Null(label));
        }

        if nests_deeper_than(value, MAX_CLAIM_DEPTH) {
            return Err(ExtraClaimErrors::TooDeep(label));
        }
    }

    Ok(())
}

/// Without recursion, so the check itself can't overflow the stack on the value it bounds.
fn nests_deeper_than(value: &Value, max: usize) -> bool {
    let mut pending = vec![(value, 0)];

    while let Some((value, depth)) = pending.pop() {
        let is_container = matches!(value, Value::Array(_) | Value::Object(_));

        if is_container && depth >= max {
            return true;
        }

        match value {
            Value::Array(items) => pending.extend(items.iter().map(|item| (item, depth + 1))),

            Value::Object(members) => {
                pending.extend(members.values().map(|member| (member, depth + 1)))
            }

            _ => {}
        }
    }

    false
}
