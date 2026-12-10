//! Tests written as an attacker: each one builds a token meant to be accepted when it should not
//! be, and checks that the crate refuses it (RFC 8725, the security considerations of RFC 7515
//! and RFC 7797, and the known attacks on JOSE libraries: McLean 2015, Wycheproof).
//!
//! Wherever it can be done, the token is signed with the real key: a refusal then proves the rule
//! did it, not a bad signature. Only what the unit tests of each piece and the Wycheproof vectors
//! of `tests/jws/wycheproof` do not attack already.
//!
//! One file for what no algorithm changes, and one for each family of algorithms, with the
//! attacks that only make sense for it.

mod token;

mod header;

mod support;

mod ed25519;

mod confusion;
