use super::key_op::KeyOp;

use super::errors::KeyOpsErrors;

/// `key_ops` (RFC 7517 §4.3): registered operations, none twice. Nothing more: which of them
/// may come together depends on `alg`, and is judged by `KeyMetadata`.
///
/// Empty is a key that does no operation of its own, not an absent `key_ops`: WebCrypto exports
/// every ECDH and X25519 public key so (WebCrypto §24.4.1 step 11, §24.4.4 step 4), and that is
/// what such a key is, an input to the derivation of the other side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyOps(Vec<KeyOp>);

impl KeyOps {
    pub(in crate::jwk) fn read(names: &[String]) -> Result<Self, KeyOpsErrors> {
        let mut ops: Vec<KeyOp> = Vec::with_capacity(KeyOp::ALL.len());

        for name in names {
            let op = KeyOp::from_name(name).ok_or(KeyOpsErrors::Unregistered)?;

            Self::add(&mut ops, op)?;
        }

        Ok(Self(ops))
    }

    /// Operations already named, held to the same rule as a read list: none twice.
    pub(in crate::jwk) fn from_ops(given: &[KeyOp]) -> Result<Self, KeyOpsErrors> {
        let mut ops: Vec<KeyOp> = Vec::with_capacity(KeyOp::ALL.len());

        for op in given {
            Self::add(&mut ops, *op)?;
        }

        Ok(Self(ops))
    }

    /// What these operations are on the public side, given what that side does: each one it
    /// does is kept, each other one becomes its counterpart if that side does it, and none is
    /// listed twice. `sign` and `verify` of a private key are `verify` of its public one.
    pub(in crate::jwk) fn public_side(&self, public: &[KeyOp]) -> Self {
        let mut ops: Vec<KeyOp> = Vec::with_capacity(public.len());

        for op in &self.0 {
            let on_public = if public.contains(op) {
                Some(*op)
            } else {
                op.counterpart().filter(|other| public.contains(other))
            };

            if let Some(op) = on_public
                && !ops.contains(&op)
            {
                ops.push(op);
            }
        }

        Self(ops)
    }

    fn add(ops: &mut Vec<KeyOp>, op: KeyOp) -> Result<(), KeyOpsErrors> {
        if ops.contains(&op) {
            return Err(KeyOpsErrors::Duplicate(op));
        }

        ops.push(op);

        Ok(())
    }

    pub(crate) fn ops(&self) -> &[KeyOp] {
        &self.0
    }
}
