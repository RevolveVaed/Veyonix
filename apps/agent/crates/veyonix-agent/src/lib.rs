//! Shared library surface for `veyonix-agent` and `veyonix-release-signer`.
//!
//! Exposes the cryptographically verified auto-updater and signed release-manifest
//! envelope engine so the endpoint verifier and release-signing CLI share a single
//! canonical specification.

pub mod updater;
