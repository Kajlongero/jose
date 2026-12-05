use crate::key::Key;

use crate::base64url;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jwa::Ed25519;

use crate::key::Private;

use super::signer::Signer;

use elliptic_curve::SecretKey;

use crate::key::material::Ed25519PrivateKey;

use crate::key::material::EcCurvePrivateKey;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 6979 writes a number without its leading zeros; RFC 7518 §3.4 writes it on `bytes`.
fn padded(hex: &str, bytes: usize) -> Vec<u8> {
    unhex(&format!("{hex:0>width$}", width = bytes * 2))
}

/// Each `(message, r, s)` signed by `key`, compared with `R‖S`, `width` bytes each.
fn signs_as_rfc_6979<S>(key: &S, width: usize, vectors: [(&str, &str, &str); 2])
where
    S: Signer,
{
    for (message, r, s) in vectors {
        let expected = [padded(r, width), padded(s, width)].concat();

        assert_eq!(key.sign(message.as_bytes()), Ok(expected), "{message}");
    }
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

/// RFC 6979 A.2.5, with SHA-256: the hash JWA pairs with P-256.
#[test]
fn es256_signs_as_rfc_6979_appendix_a_2_5_says() {
    let key: Key<Private<Es256>> = Key::from_held(EcCurvePrivateKey::from_secret(
        SecretKey::from_slice(&padded(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            32,
        ))
        .unwrap(),
    ));

    signs_as_rfc_6979(
        &key,
        32,
        [
            (
                "sample",
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            ),
            (
                "test",
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            ),
        ],
    );
}

/// RFC 6979 A.2.6, with SHA-384: the hash JWA pairs with P-384.
#[test]
fn es384_signs_as_rfc_6979_appendix_a_2_6_says() {
    let key: Key<Private<Es384>> = Key::from_held(EcCurvePrivateKey::from_secret(
        SecretKey::from_slice(&padded(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
            48,
        ))
        .unwrap(),
    ));

    signs_as_rfc_6979(
        &key,
        48,
        [
            (
                "sample",
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
            ),
            (
                "test",
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
            ),
        ],
    );
}

/// RFC 6979 A.2.7, with SHA-512: the hash JWA pairs with P-521. Its numbers have 521 bits, so
/// each half of `R‖S` starts with a zero byte that must stay.
#[test]
fn es512_signs_as_rfc_6979_appendix_a_2_7_says() {
    let key: Key<Private<Es512>> = Key::from_held(EcCurvePrivateKey::from_secret(
        SecretKey::from_slice(&padded(
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
            66,
        ))
        .unwrap(),
    ));

    signs_as_rfc_6979(
        &key,
        66,
        [
            (
                "sample",
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
                "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
            ),
            (
                "test",
                "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
                "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3",
            ),
        ],
    );
}
