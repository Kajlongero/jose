# Wycheproof test vectors

Copied as they are from [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/`,
commit `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (2026-10-23), under the Apache License 2.0
(`LICENSE`). Each file comes with the test that runs it, through the public API only.

| File | Run by |
|---|---|
| `ed25519_test.json` | `tests/jws/wycheproof/ed25519.rs`; its keys of small or mixed order, `acceptable` for Wycheproof, are refused when read |

To refresh them, download the same files from a newer commit and update the hash above.
