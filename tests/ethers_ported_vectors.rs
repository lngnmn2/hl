//! Validation suite ported from canonical `ethers.js` and `ethereumjs-wallet` test vectors.
//! Proves total deterministic equivalence of our pure functional architecture against standard JS implementations.
#![deny(unsafe_code)]

use flash35::domain::crypto::{
    derive_hd_path_recursively, mnemonic_to_seed, private_key_to_address, pure_hex_encode,
};
use flash35::domain::types::{DerivedKey, MnemonicString, WalletError};
use std::rc::Rc;

/// Vector 1: Canonical BIP-39 / BIP-44 Test Vector from `ethers.js` & `ethereumjs-wallet`
/// Mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
/// Passphrase: ""
const ETHERS_JS_TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Expected Seed (PBKDF2 HMAC-SHA512)
const EXPECTED_SEED_HEX: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

/// Expected Private Key at derivation path m/44'/60'/0'/0/0
const EXPECTED_PRIVATE_KEY_HEX: &str =
    "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727";

/// Expected Ethereum Address derived from the private key via Keccak256
const EXPECTED_ETH_ADDRESS_HEX: &str = "9858effd232b4033e47d90003d41ec34ecaeda94";

/// Ported Test 1: Mnemonic to Seed Generation (`ethers.utils.mnemonicToSeed`)
#[test]
fn ethers_js_mnemonic_to_seed_equivalence() -> Result<(), WalletError> {
    let phrase = MnemonicString::try_new(Rc::from(ETHERS_JS_TEST_MNEMONIC))?;

    // Evaluate the pure combinatorial fold over PBKDF2
    let calculated_seed = mnemonic_to_seed(&phrase, "");

    let calculated_hex = pure_hex_encode(&*calculated_seed);

    // Prove equivalence against the hardcoded ethers.js vector
    assert_eq!(&*calculated_hex, EXPECTED_SEED_HEX);
    Ok(())
}

/// Ported Test 2: Hierarchical Deterministic Derivation (`ethers.Wallet.fromMnemonic`)
#[test]
fn ethers_js_hdnode_derivation_path_equivalence() -> Result<(), WalletError> {
    let phrase = MnemonicString::try_new(Rc::from(ETHERS_JS_TEST_MNEMONIC))?;
    let seed = mnemonic_to_seed(&phrase, "");

    // Execute the nested HMAC-SHA512 transformations across the m/44'/60'/0'/0/0 path
    let derived_private_key = derive_hd_path_recursively(&seed)?;

    let calculated_key_hex = pure_hex_encode(&*derived_private_key);

    assert_eq!(&*calculated_key_hex, EXPECTED_PRIVATE_KEY_HEX);
    Ok(())
}

/// Ported Test 3: Public Key to Ethereum Address (`ethers.utils.computeAddress`)
#[test]
fn ethers_js_address_computation_equivalence() -> Result<(), WalletError> {
    // Reconstruct the precise private key state from the ethers.js vector
    let mut raw_key_bytes = [0u8; 32];
    // "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"
    raw_key_bytes.copy_from_slice(&[
        0x1a, 0xb4, 0x2c, 0xc4, 0x12, 0xb6, 0x18, 0xbd, 0xea, 0x3a, 0x59, 0x9e, 0x3c, 0x9b, 0xae,
        0x19, 0x9e, 0xbf, 0x03, 0x08, 0x95, 0xb0, 0x39, 0xe9, 0xdb, 0x1e, 0x30, 0xda, 0xfb, 0x12,
        0xb7, 0x27,
    ]);
    let private_key = DerivedKey::new(raw_key_bytes);

    // Execute the pure uncompressed public key Keccak256 hash
    let calculated_address = private_key_to_address(&private_key)?;

    let calculated_address_hex = pure_hex_encode(&*calculated_address);

    assert_eq!(&*calculated_address_hex, EXPECTED_ETH_ADDRESS_HEX);
    Ok(())
}
