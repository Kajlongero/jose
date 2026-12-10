use std::borrow::Cow;

use serde_json::json;

use serde_json::Value;

use super::ClaimName;

use super::ExtraClaimErrors;

use super::validate::validate;

use crate::json::parse_object_deep;

use super::constants::MAX_CLAIM_DEPTH;

fn one(name: &'static str, value: Value) -> Vec<(Cow<'static, str>, Value)> {
    vec![(Cow::Borrowed(name), value)]
}

fn nested(levels: usize) -> Value {
    (0..levels).fold(json!(1), |inner, _| json!([inner]))
}

#[test]
fn every_name_of_rfc_7519_section_4_1_is_refused() {
    // Written out again on purpose: a loop over `REGISTERED_CLAIMS` can't see one missing.
    for name in ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"] {
        assert_eq!(
            validate(&one(name, json!(1))),
            Err(ExtraClaimErrors::Registered(ClaimName::Static(name))),
            "{name}"
        );
    }
}

#[test]
fn registered_names_are_case_sensitive() {
    assert_eq!(validate(&one("ISS", json!(1))), Ok(()));
}

#[test]
fn a_name_that_is_empty_or_not_visible_ascii_is_refused() {
    assert_eq!(
        validate(&one("", json!(1))),
        Err(ExtraClaimErrors::EmptyName)
    );

    assert_eq!(
        validate(&one("\u{202e}pxe", json!(1))),
        Err(ExtraClaimErrors::CharNotAllowedInName(ClaimName::Static(
            "\u{202e}pxe"
        )))
    );
}

#[test]
fn a_name_set_twice_is_refused_whatever_way_it_came() {
    let extra = vec![
        (Cow::Borrowed("tenant"), json!("a")),
        (Cow::Owned("tenant".to_owned()), json!("b")),
    ];

    assert_eq!(
        validate(&extra),
        Err(ExtraClaimErrors::Duplicate(ClaimName::Dynamic))
    );
}

#[test]
fn a_name_made_at_run_time_is_never_repeated_in_the_error() {
    let error = validate(&[(Cow::Owned("iss".to_owned()), json!(1))]).unwrap_err();

    assert_eq!(error, ExtraClaimErrors::Registered(ClaimName::Dynamic));

    assert!(!error.to_string().contains("iss"), "{error}");
}

#[test]
fn a_name_given_as_static_is_escaped_in_the_error() {
    let error = ExtraClaimErrors::CharNotAllowedInName(ClaimName::Static("\u{202e}pxe"));

    assert!(error.to_string().is_ascii(), "{error}");
}

#[test]
fn a_claim_that_is_null_is_refused_and_a_null_inside_one_is_kept() {
    assert_eq!(
        validate(&one("cnf", Value::Null)),
        Err(ExtraClaimErrors::Null(ClaimName::Static("cnf")))
    );

    assert_eq!(validate(&one("cnf", json!({ "jkt": null }))), Ok(()));
}

#[test]
fn the_depth_limit_is_the_one_the_crate_reads_back() {
    for (levels, fits) in [(MAX_CLAIM_DEPTH, true), (MAX_CLAIM_DEPTH + 1, false)] {
        let value = nested(levels);

        let payload = serde_json::to_vec(&json!({ "a": value.clone() })).unwrap();

        assert_eq!(
            parse_object_deep(&payload, usize::MAX).is_ok(),
            fits,
            "{levels}"
        );

        assert_eq!(validate(&one("a", value)).is_ok(), fits, "{levels}");
    }
}

#[test]
fn objects_count_as_levels_too() {
    let value = (0..=MAX_CLAIM_DEPTH).fold(json!(1), |inner, _| json!({ "k": inner }));

    assert_eq!(
        validate(&one("a", value)),
        Err(ExtraClaimErrors::TooDeep(ClaimName::Static("a")))
    );
}
