//! # Pure Foundational Domain Layer
//! Enforces compile-time mathematical invariants via explicit type definitions.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ops::Deref;
use std::rc::Rc;

/// A validated 12 or 24-word BIP-39 mnemonic phrase.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct MnemonicString(Rc<str>);

impl MnemonicString {
    /// Safe construction of a mnemonic value type.
    /// Performs basic BIP-39 structural validation.
    pub fn try_new(phrase: Rc<str>) -> Result<Self, WalletError> {
        match phrase.split_whitespace().count() {
            12 | 15 | 18 | 21 | 24 => Ok(MnemonicString(phrase)),
            _ => Err(WalletError::InvalidMnemonic),
        }
    }
}

impl Deref for MnemonicString {
    type Target = str;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for MnemonicString {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Network selection for net-agnostic execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Network {
    /// Hyperliquid Mainnet (Chain ID 1337)
    #[default]
    Mainnet,
    /// Hyperliquid Testnet (Chain ID 421614 / 0x66eee)
    Testnet,
}

impl Network {
    /// Returns the L1 Chain ID (for trading).
    #[inline]
    pub const fn l1_chain_id(&self) -> u64 {
        match self {
            Network::Mainnet => 1337,
            Network::Testnet => 421614,
        }
    }

    /// Returns the name string used in EIP-712 messages.
    #[inline]
    pub const fn name(&self) -> &'static str {
        match self {
            Network::Mainnet => "Mainnet",
            Network::Testnet => "Testnet",
        }
    }
}

/// Human-readable agent alias constrained by protocol limits (1-16 chars).
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct AgentName(Rc<str>);

impl AgentName {
    /// Safe construction of an agent name.
    pub fn try_new(name: Rc<str>) -> Result<Self, WalletError> {
        match name.len() {
            1..=16 => Ok(AgentName(name)),
            _ => Err(WalletError::CryptoFailure),
        }
    }
}

impl Deref for AgentName {
    type Target = str;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for AgentName {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// A 64-byte BIP-39 seed array wrapper.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct Seed512([u8; 64]);

impl Seed512 {
    /// Safe construction of a 512-bit master cryptographic seed.
    #[inline]
    pub const fn new(bytes: [u8; 64]) -> Self {
        Seed512(bytes)
    }
}

impl std::fmt::Debug for Seed512 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Seed512").field(&"***REDACTED***").finish()
    }
}

impl Deref for Seed512 {
    type Target = [u8; 64];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8; 64]> for Seed512 {
    #[inline]
    fn as_ref(&self) -> &[u8; 64] {
        &self.0
    }
}

/// A 64-byte BIP-32 seed array wrapper.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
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
        &self.0
    }
}

impl AsRef<[u8; 64]> for Seed64 {
    #[inline]
    fn as_ref(&self) -> &[u8; 64] {
        &self.0
    }
}

/// A validated cryptographic private key wrapper holding an immutable inner array pointer.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct DerivedKey([u8; 32]);

impl DerivedKey {
    /// Safe construction of a wrapped private scalar node.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        DerivedKey(bytes)
    }
}


impl Deref for DerivedKey {
    type Target = [u8; 32];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8; 32]> for DerivedKey {
    #[inline]
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A validated 20-byte L1/Ethereum hex-compatible address wrapper.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct WalletAddress([u8; 20]);

impl WalletAddress {
    /// Safe construction of a wrapped address payload.
    #[inline]
    pub const fn new(bytes: [u8; 20]) -> Self {
        WalletAddress(bytes)
    }
}


impl Deref for WalletAddress {
    type Target = [u8; 20];
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8; 20]> for WalletAddress {
    #[inline]
    fn as_ref(&self) -> &[u8; 20] {
        &self.0
    }
}

/// An immutable, heap-allocated EIP-712 recoverable hex signature string.
#[derive(Debug, Clone, Eq, PartialEq, Hash)]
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
        &self.0
    }
}

impl AsRef<str> for HexSignature {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Strongly-typed failure modes for pure algebraic execution.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq, Hash)]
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

// --- Algebraic Morphisms ---

impl From<[u8; 32]> for DerivedKey {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        DerivedKey::new(bytes)
    }
}

impl From<[u8; 20]> for WalletAddress {
    #[inline]
    fn from(bytes: [u8; 20]) -> Self {
        WalletAddress::new(bytes)
    }
}

impl TryFrom<&str> for WalletAddress {
    type Error = WalletError;
    #[inline]
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        let clean = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(clean).map_err(|_| WalletError::CryptoFailure)?;
        match bytes.try_into() {
            Ok(arr) => Ok(WalletAddress::new(arr)),
            Err(_) => Err(WalletError::CryptoFailure),
        }
    }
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
    fn hex_signature_must_exhibit_deref_equivalence() {
        let sig = HexSignature::new(std::rc::Rc::from("0x1234"));
        assert_eq!(&*sig, "0x1234");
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
    fn hex_signature_must_support_coerced_deref() {
        let sig = HexSignature::new(Rc::from("0xabcdef"));
        assert_eq!(&*sig, "0xabcdef");
    }

    #[test]
    fn mnemonic_must_obey_bip39_word_count_laws() {
        let valid_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(MnemonicString::try_new(Rc::from(valid_phrase)).is_ok());

        let invalid_phrase = "abandon abandon";
        assert!(MnemonicString::try_new(Rc::from(invalid_phrase)).is_err());
    }
}
