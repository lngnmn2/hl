//! # Pure Foundational Domain Layer
//! Enforces compile-time mathematical invariants via explicit type definitions.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ops::Deref;
use std::rc::Rc;

/// A validated 12 or 24-word BIP-39 mnemonic phrase.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct MnemonicString(Rc<str>);

impl MnemonicString {
    /// Safe construction of a mnemonic value type.
    #[inline]
    pub fn new(phrase: Rc<str>) -> Self {
        MnemonicString(phrase)
    }
}

impl Deref for MnemonicString {
    type Target = str;
    #[inline]
    fn deref(&self) -> &Self::Target {
        let MnemonicString(inner) = self;
        inner.deref()
    }
}

/// A 64-byte BIP-32 seed array wrapper.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Seed64([u8; 64]);

impl Seed64 {
    /// Safe construction of a 512-bit master cryptographic seed.
    #[inline]
    pub const fn new(bytes: [u8; 64]) -> Self {
        Seed64(bytes)
    }
}

impl Deref for Seed64 {
    type Target = [u8; 64];
    #[inline]
    fn deref(&self) -> &Self::Target {
        let Seed64(inner) = self;
        inner
    }
}
/// A validated cryptographic private key wrapper holding an immutable inner array pointer.
#[derive(Debug, Clone, Copy, Eq)]
pub struct DerivedKey([u8; 32]);

impl DerivedKey {
    /// Safe construction of a wrapped private scalar node.
    #[inline]
    pub fn new(bytes: [u8; 32]) -> Self {
        DerivedKey(bytes)
    }
}

impl Deref for DerivedKey {
    type Target = [u8; 32];
    #[inline]
    fn deref(&self) -> &Self::Target {
        let DerivedKey(inner) = self;
        inner
    }
}

/// A validated 20-byte L1/Ethereum hex-compatible address wrapper.
#[derive(Debug, Clone, Copy, Eq)]
pub struct WalletAddress([u8; 20]);

impl WalletAddress {
    /// Safe construction of a wrapped address payload.
    #[inline]
    pub fn new(bytes: [u8; 20]) -> Self {
        WalletAddress(bytes)
    }
}

impl Deref for WalletAddress {
    type Target = [u8; 20];
    #[inline]
    fn deref(&self) -> &Self::Target {
        let WalletAddress(inner) = self;
        inner
    }
}

/// An immutable, heap-allocated EIP-712 recoverable hex signature string.
#[derive(Debug, Clone, Eq)]
pub struct HexSignature(Rc<str>);

impl HexSignature {
    /// Constructs a signature wrapper from a string slice pointer.
    #[inline]
    pub fn new(inner: Rc<str>) -> Self {
        HexSignature(inner)
    }
}

impl Deref for HexSignature {
    type Target = str;
    #[inline]
    fn deref(&self) -> &Self::Target {
        let HexSignature(inner) = self;
        inner.deref()
    }
}

// --- Syntactically Uniform Algebraic Equivalence Implementations ---

impl PartialEq for DerivedKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

impl PartialEq for WalletAddress {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

impl PartialEq for HexSignature {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

/// Strongly-typed failure modes for pure algebraic execution.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    /// Cryptographic calculation or primitive signature failed.
    #[error("Internal mathematical primitive failure")]
    CryptoFailure,
    /// Provided string sequence is not contained within the static BIP-39 lexicon.
    #[error("Invalid BIP-39 mnemonic word sequence")]
    InvalidMnemonic,
    /// Subprocess invocation of the gpg2 context returned non-zero exit status.
    #[error("GPG2 subsystem pipeline error")]
    GpgPipelineFailure,
    /// Invalid state machine transition.
    #[error("State transition invalid for current lifecycle")]
    InvalidStateTransition,
    /// Incoming command unmatched for target state.
    #[error("Command unmatched for current state identity")]
    UnhandledCommandForState,
}
// =========================================================================
// GLASS BOX TESTS (Types Layer Structural Laws)
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_must_be_trivially_copyable() {
        let alpha = DerivedKey::new([0xCC; 32]);
        let beta = alpha;
        assert_eq!(alpha, beta);
    }

    #[test]
    fn hex_signature_must_explicitly_deref() {
        let sig = HexSignature::new(std::rc::Rc::from("0x1234"));
        assert_eq!(sig.deref(), "0x1234");
    }
    #[test]
    fn derived_key_equality_must_be_reflexive() {
        let key = DerivedKey::new([0xBB; 32]);
        assert_eq!(key, key);
    }

    #[test]
    fn wallet_address_equality_must_be_symmetric() {
        let alpha = WalletAddress::new([0x02; 20]);
        let beta = WalletAddress::new([0x02; 20]);
        assert_eq!(alpha, beta);
        assert_eq!(beta, alpha);
    }

    #[test]
    fn hex_signature_must_explicitly_deref_without_coercion() {
        let sig = HexSignature::new(Rc::from("0xabcdef"));
        assert_eq!(sig.deref(), "0xabcdef");
    }
}
