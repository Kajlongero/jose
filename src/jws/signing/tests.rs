use crate::key::Key;

use crate::base64url;

use crate::jwa::Ed25519;

use crate::key::Private;

use super::signer::Signer;

use crate::key::material::Ed25519PrivateKey;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn ed25519(seed: &[u8]) -> Key<Private<Ed25519>> {
    let seed: [u8; 32] = seed.try_into().unwrap();

    Key::from_held(Ed25519PrivateKey::from_seed(&seed))
}

#[test]
fn ed25519_signs_as_rfc_8032_section_7_1_says() {
    // TEST 1, 2 and 3: secret key, message, signature.
    for (seed, message, signature) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ] {
        assert_eq!(
            ed25519(&unhex(seed)).sign(&unhex(message)),
            Ok(unhex(signature)),
            "{seed}"
        );
    }
}

/// The header of A.4 says `EdDSA` and this crate writes `Ed25519`: what is compared is the
/// signature of the same signing input, not the token.
#[test]
fn ed25519_signs_the_jws_of_rfc_8037_appendix_a_4() {
    let seed = base64url::decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap();

    let signature = base64url::decode(
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
    )
    .unwrap();

    assert_eq!(
        ed25519(&seed).sign(b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"),
        Ok(signature)
    );
}
