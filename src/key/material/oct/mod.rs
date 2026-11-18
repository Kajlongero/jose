mod errors;

mod oct_secret_key;

#[cfg(test)]
mod tests;

pub use errors::OctKeyErrors;

pub(crate) use oct_secret_key::OctSecretKey;
