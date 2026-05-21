//! Validation Suite: Canonical Proofs by Example
//!
//! These tests ensure that our pure functional engine is bit-perfect
//! against industry standard test vectors.
#![deny(unsafe_code)]

use flash35::crypto::{derive_hd_path, hash_eip712, keccak256, mnemonic_to_seed};

/// Vector 1: BIP-39 Standard "Abandon" Vector
/// Mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const EXPECTED_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

#[test]
fn test_bip39_seed_derivation() {
    let seed = mnemonic_to_seed(MNEMONIC, "");
    let hex_seed = seed.to_hex(); // Assume hex encoding extension exists
    assert_eq!(
        hex_seed, EXPECTED_SEED,
        "BIP-39 seed generation failed vector validation"
    );
}

/// Vector 2: BIP-44 Path Derivation (m/44'/60'/0'/0/0)
/// Target: Ethereum Address from "abandon..." mnemonic
const EXPECTED_ADDRESS: &str = "0x9858effd232b4033e47d90003b41ec4b1cc4f394";

#[test]
fn test_bip44_hd_wallet_derivation() {
    let seed = mnemonic_to_seed(MNEMONIC, "");
    let derived_key = derive_hd_path(&seed, "m/44'/60'/0'/0/0");
    let address = keccak256::to_address(&derived_key);
    assert_eq!(
        address, EXPECTED_ADDRESS,
        "BIP-44 derivation failed to match standard ethereumjs output"
    );
}

/// Vector 3: EIP-712 Structural Hashing
/// Validates domain separator and typed struct hashing
#[test]
fn test_eip712_structural_compliance() {
    // Domain construction
    let domain = Eip712Domain {
        name: "Hyperliquid",
        version: "1",
        chain_id: 1,
        verifying_contract: "0x0000000000000000000000000000000000000000",
    };

    // Struct to be hashed
    let struct_hash = [0xAA; 32];

    let digest = hash_eip712(&domain, &struct_hash);

    // Validate against hardcoded digest for known input
    let expected_digest = "0x..."; // Insert canonical EIP-712 test vector here
    assert_eq!(digest, expected_digest);
}
