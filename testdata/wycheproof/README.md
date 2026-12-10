# Wycheproof test vectors

Copied as they are from [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/`,
commit `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (2026-10-23), under the Apache License 2.0
(`LICENSE`). Each file comes with the test that runs it, through the public API only.

| File | Run by |
|---|---|
| `ed25519_test.json` | `tests/jws/wycheproof/ed25519.rs`; its keys of small or mixed order, `acceptable` for Wycheproof, are refused when read |
| `ecdsa_secp256r1_sha256_p1363_test.json`, `ecdsa_secp384r1_sha384_p1363_test.json`, `ecdsa_secp521r1_sha512_p1363_test.json` | `tests/jws/wycheproof/ecdsa.rs`; `R‖S` is the signature of RFC 7518 §3.4 |
| `hmac_sha256_test.json`, `hmac_sha384_test.json`, `hmac_sha512_test.json` | `tests/jws/wycheproof/hmac.rs`; its keys shorter than their hash and its tags cut short, valid for Wycheproof, are refused (RFC 7518 §3.2) |

To refresh them, download the same files from a newer commit and update the hash above.
