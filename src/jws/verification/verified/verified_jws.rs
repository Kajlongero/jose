use super::verified_header::VerifiedHeader;

/// A JWS whose signature your key checked: the header and the payload are the ones it signed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJws {
    header: VerifiedHeader,

    payload: Vec<u8>,
}

impl VerifiedJws {
    pub(crate) fn new(header: VerifiedHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    pub fn header(&self) -> &VerifiedHeader {
        &self.header
    }

    /// Exactly the bytes that were signed.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}
