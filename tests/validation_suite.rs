//! Validation Suite: Canonical Proofs by Example
//!
//! These tests ensure that our pure functional engine is bit-perfect
//! against industry standard test vectors.
#![deny(unsafe_code)]

use flash35::domain::crypto::{derive_hd_path_recursively, mnemonic_to_seed, private_key_to_address, pure_hex_encode};
use flash35::domain::types::{MnemonicString, WalletError};
use std::rc::Rc;

/// Vector 1: BIP-39 Standard "Abandon" Vector
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const EXPECTED_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

#[test]
fn test_bip39_seed_derivation() -> Result<(), WalletError> {
    let phrase = MnemonicString::try_new(Rc::from(MNEMONIC))?;
    let seed = mnemonic_to_seed(&phrase, "");
    let hex_seed = pure_hex_encode(&*seed);
    assert_eq!(
        &*hex_seed, EXPECTED_SEED,
        "BIP-39 seed generation failed vector validation"
    );
    Ok(())
}

/// Vector 2: BIP-44 Path Derivation (m/44'/60'/0'/0/0)
/// Target: Ethereum Address from "abandon..." mnemonic
const EXPECTED_ADDRESS: &str = "9858effd232b4033e47d90003d41ec34ecaeda94";

#[test]
fn test_bip44_hd_wallet_derivation() -> Result<(), WalletError> {
    let phrase = MnemonicString::try_new(Rc::from(MNEMONIC))?;
    let seed = mnemonic_to_seed(&phrase, "");
    let derived_key = derive_hd_path_recursively(&seed)?;
    let address = private_key_to_address(&derived_key)?;
    let hex_address = pure_hex_encode(&*address);
    assert_eq!(
        &*hex_address, EXPECTED_ADDRESS,
        "BIP-44 derivation failed to match standard ethereumjs output"
    );
    Ok(())
}
