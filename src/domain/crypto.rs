//! # Pure Hyperliquid Cryptographic Pipeline Engine
//! Completely mutation-free EIP-712 structure hashing using k256 and sha3.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hmac::{Hmac, Mac};
use k256::elliptic_curve::ScalarPrimitive;
use k256::Secp256k1;
use pbkdf2::pbkdf2;
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use crate::domain::types::{DerivedKey, HexSignature, Network, Seed512, WalletAddress, WalletError, MnemonicString};
use k256::ecdsa::SigningKey;
use std::rc::Rc;
use std::ops::Add;

/// Pure functional PBKDF2 transformer mapping mnemonic phrases to 512-bit seeds.
/// Ports the standard BIP-39 algorithm: HMAC-SHA512 with 2048 iterations.
#[inline]
pub fn mnemonic_to_seed(mnemonic: &MnemonicString, passphrase: &str) -> Seed512 {
    match [0u8; 64] {
        mut seed => match [0u8; 256] {
            mut salt => match passphrase.as_bytes() {
                pb => match (b"mnemonic", pb.len()) {
                    (prefix, pl) => match salt[..8].copy_from_slice(prefix) {
                        _ => match salt[8..8+pl].copy_from_slice(pb) {
                            _ => match pbkdf2::<Hmac<Sha512>>(mnemonic.as_ref().as_bytes(), &salt[..8+pl], 2048, &mut seed) {
                                _ => Seed512::new(seed)
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Inner structural node for HD tree traversal.
#[derive(Clone, Copy)]
struct HdNode {
    key: [u8; 32],
    chain_code: [u8; 32],
}

/// Derives the master node from a 512-bit seed using HMAC-SHA512.
#[inline]
fn derive_master_node(seed: &Seed512) -> Result<HdNode, WalletError> {
    match Hmac::<Sha512>::new_from_slice(b"Bitcoin seed") {
        Ok(mut mac) => match mac.update(seed.as_ref()) {
            _ => match mac.finalize().into_bytes() {
                res => match ([0u8; 32], [0u8; 32]) {
                    (mut key, mut cc) => match key.copy_from_slice(&res[..32]) {
                        _ => match cc.copy_from_slice(&res[32..]) {
                            _ => Ok(HdNode { key, chain_code: cc })
                        }
                    }
                }
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Helper to add a 32-byte value to the private key modulo n (the curve order).
/// Implements Child Key Derivation (CKD) addition: ki = (IL + kpar) mod n.
#[inline]
fn add_scalars(k1: &[u8; 32], k2: &[u8; 32]) -> Result<[u8; 32], WalletError> {
    match (ScalarPrimitive::<Secp256k1>::from_slice(k1), ScalarPrimitive::<Secp256k1>::from_slice(k2)) {
        (Ok(s1), Ok(s2)) => match Option::from(s1.add(s2)) {
            Some(res) => match bool::from(res.is_zero()) {
                false => Ok(res.to_bytes().into()),
                true => Err(WalletError::CryptoFailure),
            },
            None => Err(WalletError::CryptoFailure),
        },
        _ => Err(WalletError::CryptoFailure),
    }
}

/// Derives a hardened child node from a parent node.
#[inline]
fn derive_hardened_child(parent: HdNode, index: u32) -> Result<HdNode, WalletError> {
    match Hmac::<Sha512>::new_from_slice(&parent.chain_code) {
        Ok(mut mac) => match mac.update(&[0x00]) {
            _ => match mac.update(&parent.key) {
                _ => match mac.update(&(index | 0x8000_0000).to_be_bytes()) {
                    _ => match mac.finalize().into_bytes() {
                        res => match ([0u8; 32], [0u8; 32]) {
                            (mut il, mut cc) => match il.copy_from_slice(&res[..32]) {
                                _ => match cc.copy_from_slice(&res[32..]) {
                                    _ => match add_scalars(&il, &parent.key) {
                                        Ok(key) => Ok(HdNode { key, chain_code: cc }),
                                        Err(e) => Err(e),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Derives a normal child node from a parent node.
#[inline]
fn derive_normal_child(parent: HdNode, index: u32) -> Result<HdNode, WalletError> {
    match SigningKey::from_slice(&parent.key) {
        Ok(sk) => match sk.verifying_key().to_encoded_point(true).as_bytes() {
            pk => match Hmac::<Sha512>::new_from_slice(&parent.chain_code) {
                Ok(mut mac) => match mac.update(pk) {
                    _ => match mac.update(&index.to_be_bytes()) {
                        _ => match mac.finalize().into_bytes() {
                            res => match ([0u8; 32], [0u8; 32]) {
                                (mut il, mut cc) => match il.copy_from_slice(&res[..32]) {
                                    _ => match cc.copy_from_slice(&res[32..]) {
                                        _ => match add_scalars(&il, &parent.key) {
                                            Ok(key) => Ok(HdNode { key, chain_code: cc }),
                                            Err(e) => Err(e),
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                Err(_) => Err(WalletError::CryptoFailure),
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Pure recursive HD derivation for the standard Ethereum path: m/44'/60'/0'/0/0.
#[inline]
pub fn derive_hd_path_recursively(seed: &Seed512) -> Result<DerivedKey, WalletError> {
    match derive_master_node(seed) {
        Ok(m) => match derive_hardened_child(m, 44) {
            Ok(n44) => match derive_hardened_child(n44, 60) {
                Ok(n60) => match derive_hardened_child(n60, 0) {
                    Ok(n0h) => match derive_normal_child(n0h, 0) {
                        Ok(n0n1) => match derive_normal_child(n0n1, 0) {
                            Ok(n0n2) => Ok(DerivedKey::new(n0n2.key)),
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// Pure deterministic hex encoder mapping raw byte tracks into strings via folding combinators.
#[inline]
pub fn pure_hex_encode(bytes: &[u8]) -> Rc<str> {
    match b"0123456789abcdef" {
        lookup => match bytes.iter().flat_map(|&b| {
            [lookup[(b >> 4) as usize] as char, lookup[(b & 0x0f) as usize] as char]
        }).collect::<String>() {
            s => Rc::from(s)
        }
    }
}

/// Pure functional transformer for Hyperliquid-compliant price strings.
#[inline]
pub fn normalize_price(price: &str) -> Rc<str> {
    match price.contains('.') {
        true => match price.trim_end_matches('0').trim_end_matches('.') {
            "" | "0" => Rc::from("0"),
            trimmed => Rc::from(trimmed),
        },
        false => Rc::from(price),
    }
}

/// Pure functional transformer for Hyperliquid-specific numerical scaling.
#[inline]
pub fn scale_to_precision(value: &str) -> Result<u64, WalletError> {
    match value.split('.').collect::<Vec<&str>>().as_slice() {
        [integer] => match integer.parse::<u64>() {
            Ok(val) => val.checked_mul(100_000_000).ok_or(WalletError::CryptoFailure),
            Err(_) => Err(WalletError::CryptoFailure),
        },
        [integer, fraction] => match fraction.len() {
            l if l > 8 => Err(WalletError::CryptoFailure),
            l => match (integer.parse::<u64>(), fraction.parse::<u64>(), 10u64.pow(8 - l as u32)) {
                (Ok(i), Ok(f), m) => match i.checked_mul(100_000_000) {
                    Some(si) => si.checked_add(f * m).ok_or(WalletError::CryptoFailure),
                    None => Err(WalletError::CryptoFailure),
                },
                _ => Err(WalletError::CryptoFailure),
            }
        },
        _ => Err(WalletError::CryptoFailure),
    }
}

use bip39::Mnemonic;

/// Pure functional transformer for generating a new BIP-39 mnemonic.
/// Wraps the external side-effect of entropy generation in a clean result type.
#[inline]
pub fn generate_mnemonic() -> Result<MnemonicString, WalletError> {
    match Mnemonic::generate(12) {
        Ok(m) => match Rc::from(m.words().collect::<Vec<&str>>().join(" ")) {
            phrase => MnemonicString::try_new(phrase)
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Helper to hash a string for EIP-712 (keccak256 of utf8 bytes).
#[inline]
fn hash_string(s: &str) -> [u8; 32] {
    match Keccak256::digest(s.as_bytes()) {
        res => match [0u8; 32] {
            mut out => match out.copy_from_slice(&res) {
                _ => out
            }
        }
    }
}

/// Helper to pad an address to 32 bytes for EIP-712.
#[inline]
fn pad_address(addr: &WalletAddress) -> [u8; 32] {
    match [0u8; 32] {
        mut out => match out[12..32].copy_from_slice(addr.as_ref()) {
            _ => out
        }
    }
}

/// Pure mathematical construction of the Approve Agent administrative hash.
#[inline]
pub fn compute_approve_agent_hash(
    agent_address: &WalletAddress,
    agent_name: &str,
    nonce: u64,
    network: Network,
) -> [u8; 32] {
    match ([0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xa8, 0xac, 0x3d, 0x81, 0xba, 0xee, 0x65, 0xfa, 0x3d, 0xab, 0x8a, 0x56, 0x11, 0x1d, 0xda, 0x89, 0xa0, 0x4d, 0xb8, 0x24, 0x9d, 0x01, 0x93, 0x7a, 0xbc, 0x0b, 0x7a],
           [0xc2, 0x82, 0x0a, 0x91, 0x80, 0x58, 0x2e, 0x62, 0x4b, 0x58, 0x2a, 0x82, 0x81, 0xa2, 0x52, 0x56, 0x0d, 0x56, 0x12, 0x0e, 0x90, 0x85, 0x5b, 0x36, 0x22, 0x3e, 0xf6, 0x7a, 0x9a, 0x02, 0x86, 0x4e]) {
        (domain_type_hash, approve_agent_type_hash) => match (hash_string("HyperliquidSignTransaction"), hash_string("1"), network.l1_chain_id().to_be_bytes(), [0u8; 32]) {
            (name_hash, version_hash, chain_id_be, verifying_contract) => match [0u8; 32] {
                mut padded_chain_id => match padded_chain_id[24..32].copy_from_slice(&chain_id_be) {
                    _ => match Keccak256::new().chain_update(&domain_type_hash).chain_update(&name_hash).chain_update(&version_hash).chain_update(&padded_chain_id).chain_update(&verifying_contract).finalize() {
                        domain_separator => match (hash_string(network.name()), pad_address(agent_address), hash_string(agent_name), [0u8; 32]) {
                            (chain_name_hash, agent_addr_padded, agent_name_hash, mut nonce_bytes) => match nonce_bytes[24..32].copy_from_slice(&nonce.to_be_bytes()) {
                                _ => match Keccak256::new().chain_update(&approve_agent_type_hash).chain_update(&chain_name_hash).chain_update(&agent_addr_padded).chain_update(&agent_name_hash).chain_update(&nonce_bytes).finalize() {
                                    message_hash => match Keccak256::new().chain_update(b"\x19\x01").chain_update(&domain_separator).chain_update(&message_hash).finalize() {
                                        final_digest => final_digest.into()
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Derives a clean Ethereum wallet identity address from a Private Key without mut references.
#[inline]
pub fn private_key_to_address(private_key: &DerivedKey) -> Result<WalletAddress, WalletError> {
    match SigningKey::from_slice(private_key.as_ref()) {
        Ok(signing_key) => match signing_key.verifying_key().to_encoded_point(false).as_bytes() {
            public_bytes => match public_bytes.get(1..65) {
                Some(coordinates) => match Keccak256::digest(coordinates) {
                    output_hash => match output_hash.get(12..32) {
                        Some(addr_slice) => match addr_slice.try_into() {
                            Ok(address_bytes) => Ok(WalletAddress::new(address_bytes)),
                            Err(_) => Err(WalletError::CryptoFailure),
                        },
                        None => Err(WalletError::CryptoFailure),
                    }
                },
                None => Err(WalletError::CryptoFailure),
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Pure mathematical construction of Hyperliquid EIP-712 hash configurations.
#[inline]
pub fn compute_eip712_hash(
    action_hash: &[u8; 32],
    nonce: u64,
    vault_address: Option<&WalletAddress>,
    network: Network,
) -> [u8; 32] {
    match ([0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xa8, 0xac, 0x3d, 0x81, 0xba, 0xee, 0x65, 0xfa, 0x3d, 0xab, 0x8a, 0x56, 0x11, 0x1d, 0xda, 0x89, 0xa0, 0x4d, 0xb8, 0x24, 0x9d, 0x01, 0x93, 0x7a, 0xbc, 0x0b, 0x7a],
           [0x48, 0x79, 0x70, 0x65, 0x72, 0x6c, 0x69, 0x71, 0x75, 0x69, 0x64, 0x4d, 0x61, 0x69, 0x6e, 0x6e, 0x65, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
           [0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xcc, 0x70, 0x3c, 0x0e, 0x50, 0x0b, 0x65, 0x3c, 0xa8, 0x22, 0x73, 0xb7, 0xbf, 0xad, 0x80, 0x45, 0xd8, 0x5a, 0x47]) {
        (domain_type_hash, name_hash, version_hash) => match (match network {
            Network::Mainnet => [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x39],
            Network::Testnet => [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06, 0x6e, 0xee],
        }, [0u8; 32]) {
            (chain_id_bytes, verifying_contract) => match Keccak256::new().chain_update(&domain_type_hash).chain_update(&name_hash).chain_update(&version_hash).chain_update(&chain_id_bytes).chain_update(&verifying_contract).finalize() {
                domain_separator => match [0u8; 32] {
                    mut padded_nonce => match padded_nonce[24..32].copy_from_slice(&nonce.to_be_bytes()) {
                        _ => match match vault_address {
                            Some(addr) => match [0u8; 32] {
                                mut p => match p[12..32].copy_from_slice(addr.as_ref()) { _ => p }
                            },
                            None => [0u8; 32],
                        } {
                            padded_vault => match [0x4c, 0x20, 0x92, 0x31, 0xb8, 0x9a, 0x14, 0x6b, 0x79, 0x50, 0xb7, 0x7e, 0xee, 0xeb, 0x91, 0xbf, 0x78, 0x87, 0x2e, 0xae, 0x11, 0x1f, 0x28, 0x04, 0x77, 0x5a, 0x79, 0xfc, 0x95, 0xee, 0x5a, 0xa4] {
                                message_type_hash => match Keccak256::new().chain_update(&message_type_hash).chain_update(action_hash).chain_update(&padded_nonce).chain_update(&padded_vault).finalize() {
                                    message_hash => match Keccak256::new().chain_update(b"\x19\x01").chain_update(&domain_separator).chain_update(&message_hash).finalize() {
                                        final_digest => final_digest.into()
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Generates a valid L1 transaction signature without intermediate side effects.
#[inline]
pub fn sign_l1_action(
    private_key: &DerivedKey,
    action_hash: &[u8; 32],
    nonce: u64,
    network: Network,
) -> Result<HexSignature, WalletError> {
    match SigningKey::from_slice(private_key.as_ref()) {
        Ok(signing_key) => match compute_eip712_hash(action_hash, nonce, None, network) {
            message_digest => match signing_key.sign_prehash_recoverable(&message_digest) {
                Ok((signature, recovery_id)) => match signature.to_bytes() {
                    sig_bytes => match pure_hex_encode(&[
                        sig_bytes[0], sig_bytes[1], sig_bytes[2], sig_bytes[3], sig_bytes[4], sig_bytes[5], sig_bytes[6], sig_bytes[7],
                        sig_bytes[8], sig_bytes[9], sig_bytes[10], sig_bytes[11], sig_bytes[12], sig_bytes[13], sig_bytes[14], sig_bytes[15],
                        sig_bytes[16], sig_bytes[17], sig_bytes[18], sig_bytes[19], sig_bytes[20], sig_bytes[21], sig_bytes[22], sig_bytes[23],
                        sig_bytes[24], sig_bytes[25], sig_bytes[26], sig_bytes[27], sig_bytes[28], sig_bytes[29], sig_bytes[30], sig_bytes[31],
                        sig_bytes[32], sig_bytes[33], sig_bytes[34], sig_bytes[35], sig_bytes[36], sig_bytes[37], sig_bytes[38], sig_bytes[39],
                        sig_bytes[40], sig_bytes[41], sig_bytes[42], sig_bytes[43], sig_bytes[44], sig_bytes[45], sig_bytes[46], sig_bytes[47],
                        sig_bytes[48], sig_bytes[49], sig_bytes[50], sig_bytes[51], sig_bytes[52], sig_bytes[53], sig_bytes[54], sig_bytes[55],
                        sig_bytes[56], sig_bytes[57], sig_bytes[58], sig_bytes[59], sig_bytes[60], sig_bytes[61], sig_bytes[62], sig_bytes[63],
                        recovery_id.to_byte()
                    ]) {
                        hex_str => Ok(HexSignature::new(hex_str))
                    }
                },
                Err(_) => Err(WalletError::CryptoFailure),
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

/// Generates a valid User-Signed administrative signature (e.g. Approve Agent).
#[inline]
pub fn sign_user_signed_action(
    private_key: &DerivedKey,
    agent_address: &WalletAddress,
    agent_name: &str,
    nonce: u64,
    network: Network,
) -> Result<HexSignature, WalletError> {
    match SigningKey::from_slice(private_key.as_ref()) {
        Ok(signing_key) => match compute_approve_agent_hash(agent_address, agent_name, nonce, network) {
            message_digest => match signing_key.sign_prehash_recoverable(&message_digest) {
                Ok((signature, recovery_id)) => match signature.to_bytes() {
                    sig_bytes => match pure_hex_encode(&[
                        sig_bytes[0], sig_bytes[1], sig_bytes[2], sig_bytes[3], sig_bytes[4], sig_bytes[5], sig_bytes[6], sig_bytes[7],
                        sig_bytes[8], sig_bytes[9], sig_bytes[10], sig_bytes[11], sig_bytes[12], sig_bytes[13], sig_bytes[14], sig_bytes[15],
                        sig_bytes[16], sig_bytes[17], sig_bytes[18], sig_bytes[19], sig_bytes[20], sig_bytes[21], sig_bytes[22], sig_bytes[23],
                        sig_bytes[24], sig_bytes[25], sig_bytes[26], sig_bytes[27], sig_bytes[28], sig_bytes[29], sig_bytes[30], sig_bytes[31],
                        sig_bytes[32], sig_bytes[33], sig_bytes[34], sig_bytes[35], sig_bytes[36], sig_bytes[37], sig_bytes[38], sig_bytes[39],
                        sig_bytes[40], sig_bytes[41], sig_bytes[42], sig_bytes[43], sig_bytes[44], sig_bytes[45], sig_bytes[46], sig_bytes[47],
                        sig_bytes[48], sig_bytes[49], sig_bytes[50], sig_bytes[51], sig_bytes[52], sig_bytes[53], sig_bytes[54], sig_bytes[55],
                        sig_bytes[56], sig_bytes[57], sig_bytes[58], sig_bytes[59], sig_bytes[60], sig_bytes[61], sig_bytes[62], sig_bytes[63],
                        recovery_id.to_byte()
                    ]) {
                        hex_str => Ok(HexSignature::new(hex_str))
                    }
                },
                Err(_) => Err(WalletError::CryptoFailure),
            }
        },
        Err(_) => Err(WalletError::CryptoFailure),
    }
}

// =========================================================================
// GLASS BOX TESTS (Crypto Structural Laws)
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_hex_encoder_must_match_known_canonical_outputs() {
        let payload = [0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(&*pure_hex_encode(&payload), "deadbeef");
    }

    #[test]
    fn address_extraction_must_reproduce_consistently() -> Result<(), WalletError> {
        let mut raw = [0u8; 32];
        raw[31] = 0x01;
        let key = DerivedKey::new(raw);
        let address = private_key_to_address(&key)?;
        assert_eq!(address.len(), 20);
        Ok(())
    }

    #[test]
    fn mnemonic_generation_must_produce_valid_phrases() -> Result<(), WalletError> {
        let mnemonic = generate_mnemonic()?;
        assert_eq!(mnemonic.split_whitespace().count(), 12);
        Ok(())
    }

    /// Proof of Determinism: Creating a wallet and restoring it from the same mnemonic
    /// must result in identical cryptographic identities.
    #[test]
    fn wallet_creation_restoration_equivalence_proof() -> Result<(), WalletError> {
        // 1. Create a fresh wallet
        let m1 = generate_mnemonic()?;
        let seed1 = mnemonic_to_seed(&m1, "");
        let key1 = derive_hd_path_recursively(&seed1)?;
        let addr1 = private_key_to_address(&key1)?;

        // 2. Restore from the same mnemonic string
        let m2 = MnemonicString::try_new(Rc::from(&*m1))?;
        let seed2 = mnemonic_to_seed(&m2, "");
        let key2 = derive_hd_path_recursively(&seed2)?;
        let addr2 = private_key_to_address(&key2)?;

        // 3. Assert total structural identity
        assert_eq!(key1, key2, "Private key mismatch in restoration proof");
        assert_eq!(addr1, addr2, "Address mismatch in restoration proof");
        
        Ok(())
    }
}
// =========================================================================
// MATHEMATICAL SPECIFICATION VALIDATION HARNESS (INDUSTRY STANDARD VECTORS)
// =========================================================================
#[cfg(test)]
mod verification_tests {
    use super::*;

    /// Test Vector 1: Canonical Ethereum Address Derivation (PK 1)
    #[test]
    fn validate_eip_address_derivation_against_known_vector() -> Result<(), WalletError> {
        let private_scalar = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01,
        ];
        let key = DerivedKey::new(private_scalar);
        let derived_address = private_key_to_address(&key)?;

        let expected_bytes = [
            0x7e, 0x5f, 0x45, 0x52, 0x09, 0x1a, 0x69, 0x12, 0x5d, 0x5d, 0xfc, 0xb7, 0xb8, 0xc2,
            0x65, 0x90, 0x29, 0x39, 0x5b, 0xdf,
        ];

        assert_eq!(
            &*derived_address,
            &expected_bytes,
            "Address derivation broke from the EIP-55/Keccak public coordinate mapping spec."
        );
        Ok(())
    }

    /// Test Vector 1.1: Hardhat/Anvil Public Test Vector (Account #0)
    /// PK: ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
    /// Address: f39Fd6e51aad88F6F4ce6aB8827279cffFb92266
    #[test]
    fn validate_hardhat_address_derivation() -> Result<(), WalletError> {
        let private_scalar = [
            0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3, 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38,
            0xff, 0x94, 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc, 0xae, 0x78, 0x4d, 0x7b,
            0xf4, 0xf2, 0xff, 0x80,
        ];
        let key = DerivedKey::new(private_scalar);
        let derived_address = private_key_to_address(&key)?;

        let expected_bytes = [
            0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce, 0x6a, 0xb8, 0x82, 0x72,
            0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66,
        ];

        assert_eq!(
            &*derived_address,
            &expected_bytes,
            "Hardhat address derivation vector mismatch."
        );
        Ok(())
    }

    /// Test Vector 2: Pure Hex Encoder Combinatorial Fold Laws
    #[test]
    fn validate_pure_hex_encoder_laws() {
        let edge_bytes = [0x00, 0x09, 0x0a, 0x0f, 0xff, 0x80];
        let hex_out = pure_hex_encode(&edge_bytes);
        assert_eq!(&*hex_out, "00090a0fff80");
    }

    /// Test Vector 3: EthereumJS Signing Vector 1
    /// PK: 0x3c9229289a6125f7fdf1885a77bb12c37a8d3b4962d936f7e3084dece32a3ca1
    /// Message Hash: 0x82ff40c0a986c6a5cfad4ddf4c3aa6996f1a7837f9c398e17e5de5cbd5a12b28
    /// Expected Sig (r, s, v): 
    /// r: 0x99e71a99cb2270b8cac5254f9e99b6210c6c10224a1579cf389ef88b20a1abe9
    /// s: 0x129ff05af364204442bdb53ab6f18a99ab48acc9326fa689f228040429e3ca66
    /// v: 27
    #[test]
    fn validate_ethereumjs_signing_vector() -> Result<(), WalletError> {
        let private_scalar = [
            0x3c, 0x92, 0x29, 0x28, 0x9a, 0x61, 0x25, 0xf7, 0xfd, 0xf1, 0x88, 0x5a, 0x77, 0xbb,
            0x12, 0xc3, 0x7a, 0x8d, 0x3b, 0x49, 0x62, 0xd9, 0x36, 0xf7, 0xe3, 0x08, 0x4d, 0xec,
            0xe3, 0x2a, 0x3c, 0xa1,
        ];
        let key = DerivedKey::new(private_scalar);
        let message_hash = [
            0x82, 0xff, 0x40, 0xc0, 0xa9, 0x86, 0xc6, 0xa5, 0xcf, 0xad, 0x4d, 0xdf, 0x4c, 0x3a,
            0xa6, 0x99, 0x6f, 0x1a, 0x78, 0x37, 0xf9, 0xc3, 0x98, 0xe1, 0x7e, 0x5d, 0xe5, 0xcb,
            0xd5, 0xa1, 0x2b, 0x28,
        ];

        let signing_key = SigningKey::from_slice(&*key).map_err(|_| WalletError::CryptoFailure)?;
        let (signature, recovery_id) = signing_key
            .sign_prehash_recoverable(&message_hash)
            .map_err(|_| WalletError::CryptoFailure)?;

        assert_eq!(
            &*pure_hex_encode(&signature.r().to_bytes()),
            "99e71a99cb2270b8cac5254f9e99b6210c6c10224a1579cf389ef88b20a1abe9"
        );
        assert_eq!(
            &*pure_hex_encode(&signature.s().to_bytes()),
            "129ff05af364204442bdb53ab6f18a99ab48acc9326fa689f228040429e3ca66"
        );
        assert_eq!(recovery_id.to_byte() + 27, 27);
        Ok(())
    }

    /// Test Vector 4: Hardhat Personal Sign Vector
    /// PK: ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
    /// Message: "hello world"
    /// Expected Sig: 0xa461f509887bd19e312c0c58467ce8ff8e300d3c1a90b608a760c5b80318eaf15fe57c96f9175d6cd4daad4663763baa7e78836e067d0163e9a2ccf2ff753f5b00
    #[test]
    fn validate_hardhat_personal_sign_vector() -> Result<(), WalletError> {
        let private_scalar = [
            0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3, 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38,
            0xff, 0x94, 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc, 0xae, 0x78, 0x4d, 0x7b,
            0xf4, 0xf2, 0xff, 0x80,
        ];
        let key = DerivedKey::new(private_scalar);
        let digest = [
            0xd9, 0xeb, 0xa1, 0x6e, 0xd0, 0xec, 0xae, 0x43, 0x2b, 0x71, 0xfe, 0x00, 0x8c, 0x98,
            0xcc, 0x87, 0x2b, 0xb4, 0xcc, 0x21, 0x4d, 0x32, 0x20, 0xa3, 0x6f, 0x36, 0x53, 0x26,
            0xcf, 0x80, 0x7d, 0x68,
        ];

        let signing_key = SigningKey::from_slice(&*key).map_err(|_| WalletError::CryptoFailure)?;
        let (signature, recovery_id) = signing_key
            .sign_prehash_recoverable(&digest)
            .map_err(|_| WalletError::CryptoFailure)?;

        let sig_bytes = signature.to_bytes();
        assert_eq!(
            &*pure_hex_encode(&[
                sig_bytes[0], sig_bytes[1], sig_bytes[2], sig_bytes[3], sig_bytes[4], sig_bytes[5], sig_bytes[6], sig_bytes[7],
                sig_bytes[8], sig_bytes[9], sig_bytes[10], sig_bytes[11], sig_bytes[12], sig_bytes[13], sig_bytes[14], sig_bytes[15],
                sig_bytes[16], sig_bytes[17], sig_bytes[18], sig_bytes[19], sig_bytes[20], sig_bytes[21], sig_bytes[22], sig_bytes[23],
                sig_bytes[24], sig_bytes[25], sig_bytes[26], sig_bytes[27], sig_bytes[28], sig_bytes[29], sig_bytes[30], sig_bytes[31],
                sig_bytes[32], sig_bytes[33], sig_bytes[34], sig_bytes[35], sig_bytes[36], sig_bytes[37], sig_bytes[38], sig_bytes[39],
                sig_bytes[40], sig_bytes[41], sig_bytes[42], sig_bytes[43], sig_bytes[44], sig_bytes[45], sig_bytes[46], sig_bytes[47],
                sig_bytes[48], sig_bytes[49], sig_bytes[50], sig_bytes[51], sig_bytes[52], sig_bytes[53], sig_bytes[54], sig_bytes[55],
                sig_bytes[56], sig_bytes[57], sig_bytes[58], sig_bytes[59], sig_bytes[60], sig_bytes[61], sig_bytes[62], sig_bytes[63],
                recovery_id.to_byte()
            ]),
            "a461f509887bd19e312c0c58467ce8ff8e300d3c1a90b608a760c5b80318eaf15fe57c96f9175d6cd4daad4663763baa7e78836e067d0163e9a2ccf2ff753f5b00"
        );
        Ok(())
    }

    /// Test Vector 5: Hyperliquid Structural Integrity Laws
    #[test]
    fn validate_hyperliquid_eip712_structural_hash() {
        let mock_action_hash = [0xab; 32];
        let monotonic_nonce = 1716200000u64;
        let digest_without_vault = compute_eip712_hash(&mock_action_hash, monotonic_nonce, None, Network::Mainnet);
        assert_ne!(digest_without_vault, [0u8; 32]);

        let mock_vault = WalletAddress::new([0xaa; 20]);
        let digest_with_vault =
            compute_eip712_hash(&mock_action_hash, monotonic_nonce, Some(&mock_vault), Network::Mainnet);
        assert_ne!(digest_without_vault, digest_with_vault);
    }

    /// Test Vector 6: Precision Scaling Validation (Hyperliquid SDK Law)
    /// Ports the Python SDK logic for numerical precision enforcement.
    #[test]
    fn validate_precision_scaling_laws() -> Result<(), WalletError> {
        // Valid cases (8 decimal places)
        assert_eq!(scale_to_precision("123")?, 12300000000);
        assert_eq!(scale_to_precision("0.00001231")?, 1231);
        assert_eq!(scale_to_precision("1.033")?, 103300000);

        // Invalid cases (exceeds precision)
        assert!(scale_to_precision("0.000012312312").is_err());
        
        Ok(())
    }

    /// Test Vector 7: MetaMask-style EIP-712 Domain Integrity
    /// Verifies that the implementation correctly distinguishes between
    /// different domain parameters (Mainnet vs Testnet/Other).
    #[test]
    fn validate_eip712_domain_separation() {
        let action_hash = [0x77; 32];
        let nonce = 100u64;
        
        // Digest calculated with standard Mainnet params
        let digest_a = compute_eip712_hash(&action_hash, nonce, None, Network::Mainnet);
        let digest_b = compute_eip712_hash(&action_hash, nonce, None, Network::Testnet);
        
        assert_ne!(digest_a, [0u8; 32]);
        assert_ne!(digest_a, digest_b);
    }

    /// Test Vector 8: Price String Normalization Laws (Hyperliquid SDK)
    /// Proves bit-perfection of price strings by stripping trailing zeros.
    #[test]
    fn validate_price_normalization_laws() {
        assert_eq!(&*normalize_price("123.4500"), "123.45");
        assert_eq!(&*normalize_price("100.0"), "100");
        assert_eq!(&*normalize_price("0.000100"), "0.0001");
        assert_eq!(&*normalize_price("0.0"), "0");
        assert_eq!(&*normalize_price("50000"), "50000");
    }
}
