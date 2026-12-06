use super::CompactErrors;

use super::UnverifiedCompact;

use crate::jwa::SigningAlgorithm;

use crate::jws::constants::MAX_TOKEN_LEN;

use crate::jws::verification::mode::ModeErrors;

const RFC_7515_A_1_SIGNING_INPUT: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

/// RFC 7797 §4.1, `{"alg":"HS256"}` signing `$.02`: the token the form cases are cut from.
const HEADER: &str = "eyJhbGciOiJIUzI1NiJ9";

const PAYLOAD: &str = "JC4wMg";

const SIGNATURE: &str = "5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ";

/// RFC 7797 §4.2: `{"alg":"HS256","b64":false,"crit":["b64"]}`.
const UNENCODED_HEADER: &str = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19";

fn error_of(token: &str) -> Option<CompactErrors> {
    UnverifiedCompact::read(token).err()
}

/// RFC 7515 A.1: the header with its CRLF and space, so a signing input encoded again would not be
/// the one signed.
#[test]
fn reads_the_jws_of_rfc_7515_appendix_a_1() {
    let token = format!("{RFC_7515_A_1_SIGNING_INPUT}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    let compact = UnverifiedCompact::read(&token).unwrap();

    assert_eq!(compact.header().alg(), SigningAlgorithm::Hs256);

    assert_eq!(
        compact.payload().as_bytes(),
        b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
    );

    assert_eq!(compact.signing_input(), RFC_7515_A_1_SIGNING_INPUT);

    assert_eq!(
        compact.signature(),
        [
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121
        ]
    );
}

/// Exactly the limit is read; one byte more is refused, and before it is split.
#[test]
fn the_token_is_measured_before_it_is_split() {
    let token = |payload: usize| format!("{HEADER}.{}.{SIGNATURE}", "A".repeat(payload));

    let fits = MAX_TOKEN_LEN - token(0).len();

    assert_eq!(token(fits).len(), MAX_TOKEN_LEN);

    assert_eq!(error_of(&token(fits)), None);

    assert_eq!(
        error_of(&token(fits + 1)),
        Some(CompactErrors::TokenTooLarge)
    );

    assert_eq!(
        error_of(&".".repeat(MAX_TOKEN_LEN + 1)),
        Some(CompactErrors::TokenTooLarge)
    );
}

/// Two segments, four, a trailing dot, and the five of a JWE (RFC 7516 §7.1).
#[test]
fn what_is_not_three_segments_is_not_compact() {
    for token in [
        String::new(),
        HEADER.to_owned(),
        format!("{HEADER}.{PAYLOAD}"),
        format!("{HEADER}.{PAYLOAD}.{SIGNATURE}."),
        format!("{HEADER}.{PAYLOAD}.{PAYLOAD}.{SIGNATURE}"),
        format!("{HEADER}.{PAYLOAD}.{PAYLOAD}.{PAYLOAD}.{SIGNATURE}"),
    ] {
        assert_eq!(error_of(&token), Some(CompactErrors::NotCompact), "{token}");
    }
}

/// RFC 7515 Appendix F, and RFC 7797 §4.2: that its payload is detached is said before its `b64`.
#[test]
fn a_detached_payload_is_not_read_as_compact() {
    for token in [
        format!("{HEADER}..{SIGNATURE}"),
        format!("{UNENCODED_HEADER}..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY"),
    ] {
        assert_eq!(
            error_of(&token),
            Some(CompactErrors::Mode(ModeErrors::DetachedPayload)),
            "{token}"
        );
    }
}

/// `Zm9v` is also base64url: read as `foo`, it would not be the payload that was signed.
#[test]
fn an_unencoded_payload_inside_is_refused() {
    for payload in ["$02", "Zm9v"] {
        assert_eq!(
            error_of(&format!("{UNENCODED_HEADER}.{payload}.{SIGNATURE}")),
            Some(CompactErrors::Mode(ModeErrors::UnencodedPayload)),
            "{payload}"
        );
    }
}

/// Unused bits set, a length no encoder gives, the standard alphabet, padding.
#[test]
fn the_payload_and_the_signature_are_only_canonical_base64url() {
    for segment in ["Zh", "Zm9vY", "Zm+v", "Zg=="] {
        assert_eq!(
            error_of(&format!("{HEADER}.{segment}.{SIGNATURE}")),
            Some(CompactErrors::PayloadNotBase64Url),
            "{segment}"
        );

        assert_eq!(
            error_of(&format!("{HEADER}.{PAYLOAD}.{segment}")),
            Some(CompactErrors::SignatureNotBase64Url),
            "{segment}"
        );
    }
}
