use crate::key::Key;

use crate::base64url;

use crate::jwa::Ed25519;

use crate::key::Public;

use super::verifier::Verifier;

use super::verifier_errors::VerifierErrors;

use crate::key::material::Ed25519PublicKey;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn ed25519(public: &[u8]) -> Key<Public<Ed25519>> {
    let public: [u8; 32] = public.try_into().unwrap();

    Key::from_held(Ed25519PublicKey::from_bytes(&public).unwrap())
}

/// TEST 1, 2 and 3 of RFC 8032 §7.1: public key, message, signature.
const RFC_8032_TESTS: [(&str, &str, &str); 3] = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

#[test]
fn ed25519_verifies_as_rfc_8032_section_7_1_says() {
    for (public, message, signature) in RFC_8032_TESTS {
        assert_eq!(
            ed25519(&unhex(public)).verify(&unhex(message), &unhex(signature)),
            Ok(()),
            "{public}"
        );
    }
}

/// The header of A.5 says `EdDSA`; what is verified is the signature of its signing input.
#[test]
fn ed25519_verifies_the_jws_of_rfc_8037_appendix_a_5() {
    let public = base64url::decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();

    let signature = base64url::decode(
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
    )
    .unwrap();

    assert_eq!(
        ed25519(&public).verify(
            b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
            &signature
        ),
        Ok(())
    );
}

/// TEST 3 of RFC 8032 §7.1, changed: the message, a bit of `R`, a bit of `S`, the signature of
/// another key, and signatures a byte short, a byte long or empty.
#[test]
fn ed25519_refuses_what_its_key_did_not_sign() {
    let [_, (other, _, other_signature), (public, message, signature)] = RFC_8032_TESTS;

    let key = ed25519(&unhex(public));

    let message = unhex(message);

    let signature = unhex(signature);

    let mut r_changed = signature.clone();

    r_changed[0] ^= 1;

    let mut s_changed = signature.clone();

    s_changed[32] ^= 1;

    let refused = Err(VerifierErrors::InvalidSignature);

    assert_eq!(key.verify(b"\xaf\x83", &signature), refused);

    assert_eq!(key.verify(&message, &r_changed), refused);

    assert_eq!(key.verify(&message, &s_changed), refused);

    assert_eq!(ed25519(&unhex(other)).verify(&message, &signature), refused);

    assert_eq!(key.verify(&message, &unhex(other_signature)), refused);

    assert_eq!(key.verify(&message, &signature[..63]), refused);

    assert_eq!(
        key.verify(&message, &[signature.as_slice(), &[0]].concat()),
        refused
    );

    assert_eq!(key.verify(&message, &[]), refused);
}
