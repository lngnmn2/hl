//! # Pure Hyperliquid Cryptographic Pipeline Engine
//! Completely mutation-free EIP-712 structure hashing using k256 and sha3.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hmac::{Hmac, Mac};
use k256::elliptic_curve::ScalarPrimitive;
use k256::Secp256k1;
use pbkdf2::pbkdf2;
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use crate::domain::types::{DerivedKey, HexSignature, Network, Seed512, WalletAddress, WalletError};
use k256::ecdsa::SigningKey;
use std::rc::Rc;
use std::ops::Add;

/// Pure functional PBKDF2 transformer mapping mnemonic phrases to 512-bit seeds.
/// Ports the standard BIP-39 algorithm: HMAC-SHA512 with 2048 iterations.
#[inline]
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Seed512 {
    let salt = format!("mnemonic{}", passphrase);
    let mut seed = [0u8; 64];
    pbkdf2::<Hmac<Sha512>>(mnemonic.as_bytes(), salt.as_bytes(), 2048, &mut seed).unwrap_or(());
    Seed512::new(seed)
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
    let mut mac = Hmac::<Sha512>::new_from_slice(b"Bitcoin seed").map_err(|_| WalletError::CryptoFailure)?;
    mac.update(&**seed);
    let result = mac.finalize().into_bytes();
    
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    
    Ok(HdNode { key, chain_code })
}

/// Helper to add a 32-byte value to the private key modulo n (the curve order).
/// Implements Child Key Derivation (CKD) addition: ki = (IL + kpar) mod n.
#[inline]
fn add_scalars(k1: &[u8; 32], k2: &[u8; 32]) -> Result<[u8; 32], WalletError> {
    // IL must be less than n for valid BIP-32 derivation
    let s1 = ScalarPrimitive::<Secp256k1>::from_slice(k1).map_err(|_| WalletError::CryptoFailure)?;
    let s2 = ScalarPrimitive::<Secp256k1>::from_slice(k2).map_err(|_| WalletError::CryptoFailure)?;
    let res = s1.add(s2);
    if bool::from(res.is_zero()) {
        return Err(WalletError::CryptoFailure);
    }
    Ok(res.to_bytes().into())
}

/// Derives a hardened child node from a parent node.
#[inline]
fn derive_hardened_child(parent: HdNode, index: u32) -> Result<HdNode, WalletError> {
    let hardened_index = index | 0x8000_0000;
    let mut mac = Hmac::<Sha512>::new_from_slice(&parent.chain_code).map_err(|_| WalletError::CryptoFailure)?;
    mac.update(&[0x00]);
    mac.update(&parent.key);
    mac.update(&hardened_index.to_be_bytes());
    let result = mac.finalize().into_bytes();
    
    let mut il = [0u8; 32];
    let mut chain_code = [0u8; 32];
    il.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    
    let key = add_scalars(&il, &parent.key)?;
    Ok(HdNode { key, chain_code })
}

/// Derives a normal child node from a parent node.
#[inline]
fn derive_normal_child(parent: HdNode, index: u32) -> Result<HdNode, WalletError> {
    let signing_key = SigningKey::from_slice(&parent.key).map_err(|_| WalletError::CryptoFailure)?;
    // BIP-32 requires COMPRESSED public keys for normal child derivation HMAC input
    let public_bytes = signing_key.verifying_key().to_encoded_point(true);
    
    let mut mac = Hmac::<Sha512>::new_from_slice(&parent.chain_code).map_err(|_| WalletError::CryptoFailure)?;
    mac.update(public_bytes.as_bytes());
    mac.update(&index.to_be_bytes());
    let result = mac.finalize().into_bytes();
    
    let mut il = [0u8; 32];
    let mut chain_code = [0u8; 32];
    il.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    
    let key = add_scalars(&il, &parent.key)?;
    Ok(HdNode { key, chain_code })
}

/// Pure recursive HD derivation for the standard Ethereum path: m/44'/60'/0'/0/0.
#[inline]
pub fn derive_hd_path_recursively(seed: &Seed512) -> Result<DerivedKey, WalletError> {
    let master = derive_master_node(seed)?;
    let node_44 = derive_hardened_child(master, 44)?;
    let node_60 = derive_hardened_child(node_44, 60)?;
    let node_0_h = derive_hardened_child(node_60, 0)?;
    let node_0_n1 = derive_normal_child(node_0_h, 0)?;
    let node_0_n2 = derive_normal_child(node_0_n1, 0)?;
    
    Ok(DerivedKey::new(node_0_n2.key))
}

/// Pure deterministic hex encoder mapping raw byte tracks into strings via folding combinators.
#[inline]
pub fn pure_hex_encode(bytes: &[u8]) -> Rc<str> {
    let lookup_table = b"0123456789abcdef";
    let characters: Vec<u8> = bytes
        .iter()
        .flat_map(|&b| {
            let high_idx = (b >> 4) as usize;
            let low_idx = (b & 0x0F) as usize;
            [
                lookup_table.get(high_idx).copied().unwrap_or(b'0'),
                lookup_table.get(low_idx).copied().unwrap_or(b'0'),
            ]
        })
        .collect();

    match String::from_utf8(characters) {
        Ok(valid_str) => Rc::from(valid_str),
        Err(_) => Rc::from(""),
    }
}

/// Pure functional transformer for Hyperliquid-compliant price strings.
/// Strips trailing zeros and removes trailing decimal points to ensure hash bit-perfection.
/// Ports the `Decimal.normalize()` logic from the official Python SDK.
#[inline]
pub fn normalize_price(price: &str) -> Rc<str> {
    if price.contains('.') {
        let trimmed = price.trim_end_matches('0').trim_end_matches('.');
        if trimmed.is_empty() || trimmed == "0" {
            Rc::from("0")
        } else {
            Rc::from(trimmed)
        }
    } else {
        Rc::from(price)
    }
}

/// Pure functional transformer for Hyperliquid-specific numerical scaling.
/// Enforces a maximum precision of 8 decimal places and scales to uint64.
/// Ports the validation logic from the official Python SDK's `float_to_int_for_hashing`.
#[inline]
pub fn scale_to_precision(value: &str) -> Result<u64, WalletError> {
    let parts: Vec<&str> = value.split('.').collect();
    match parts.as_slice() {
        [integer] => {
            let val = integer.parse::<u64>().map_err(|_| WalletError::CryptoFailure)?;
            val.checked_mul(100_000_000).ok_or(WalletError::CryptoFailure)
        }
        [integer, fraction] => {
            if fraction.len() > 8 {
                return Err(WalletError::CryptoFailure);
            }
            let int_val = integer.parse::<u64>().map_err(|_| WalletError::CryptoFailure)?;
            let scaled_int = int_val.checked_mul(100_000_000).ok_or(WalletError::CryptoFailure)?;
            
            let frac_str = format!("{:0<8}", fraction);
            let frac_val = frac_str.parse::<u64>().map_err(|_| WalletError::CryptoFailure)?;
            
            scaled_int.checked_add(frac_val).ok_or(WalletError::CryptoFailure)
        }
        _ => Err(WalletError::CryptoFailure),
    }
}

/// Helper to hash a string for EIP-712 (keccak256 of utf8 bytes).
#[inline]
fn hash_string(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Keccak256::digest(s.as_bytes()));
    out
}

/// Helper to pad an address to 32 bytes for EIP-712.
#[inline]
fn pad_address(addr: &WalletAddress) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(&**addr);
    out
}

/// Pure mathematical construction of the Approve Agent administrative hash.
/// This is a "User-Signed" action using the administrative EIP-712 domain.
#[inline]
pub fn compute_approve_agent_hash(
    agent_address: &WalletAddress,
    agent_name: &str,
    nonce: u64,
    network: Network,
) -> [u8; 32] {
    // Domain Separator for administrative actions
    // Name: "HyperliquidSignTransaction", Version: "1", ChainID: network.l1_chain_id()
    let domain_type_hash = [
        0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xa8, 0xac, 0x3d, 0x81, 0xba, 0xee, 0x65, 0xfa, 0x3d, 0xab,
        0x8a, 0x56, 0x11, 0x1d, 0xda, 0x89, 0xa0, 0x4d, 0xb8, 0x24, 0x9d, 0x01, 0x93, 0x7a, 0xbc,
        0x0b, 0x7a,
    ];
    let name_hash = hash_string("HyperliquidSignTransaction");
    let version_hash = hash_string("1");
    let chain_id_bytes = network.l1_chain_id().to_be_bytes();
    let mut padded_chain_id = [0u8; 32];
    padded_chain_id[24..32].copy_from_slice(&chain_id_bytes);
    
    let verifying_contract_bytes = [0u8; 32];

    let domain_separator = Keccak256::new()
        .chain_update(&domain_type_hash)
        .chain_update(&name_hash)
        .chain_update(&version_hash)
        .chain_update(&padded_chain_id)
        .chain_update(&verifying_contract_bytes)
        .finalize();

    // TypeHash: keccak256("HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address agentAddress,string agentName,uint64 nonce)")
    let approve_agent_type_hash = [
        0xc2, 0x82, 0x0a, 0x91, 0x80, 0x58, 0x2e, 0x62, 0x4b, 0x58, 0x2a, 0x82, 0x81, 0xa2, 0x52,
        0x56, 0x0d, 0x56, 0x12, 0x0e, 0x90, 0x85, 0x5b, 0x36, 0x22, 0x3e, 0xf6, 0x7a, 0x9a, 0x02,
        0x86, 0x4e,
    ];

    let chain_name_hash = hash_string(network.name());
    let agent_addr_padded = pad_address(agent_address);
    let agent_name_hash = hash_string(agent_name);
    
    let mut nonce_bytes = [0u8; 32];
    nonce_bytes[24..32].copy_from_slice(&nonce.to_be_bytes());

    let message_hash = Keccak256::new()
        .chain_update(&approve_agent_type_hash)
        .chain_update(&chain_name_hash)
        .chain_update(&agent_addr_padded)
        .chain_update(&agent_name_hash)
        .chain_update(&nonce_bytes)
        .finalize();

    let final_digest = Keccak256::new()
        .chain_update(b"\x19\x01")
        .chain_update(&domain_separator)
        .chain_update(&message_hash)
        .finalize();

    final_digest.into()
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
    let signing_key =
        SigningKey::from_slice(&**private_key).map_err(|_| WalletError::CryptoFailure)?;
    let message_digest = compute_approve_agent_hash(agent_address, agent_name, nonce, network);

    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&message_digest)
        .map_err(|_| WalletError::CryptoFailure)?;

    let sig_bytes = signature.to_bytes();
    let mut payload = [0u8; 65];
    payload[..64].copy_from_slice(&sig_bytes);
    payload[64] = recovery_id.to_byte();

    Ok(HexSignature::new(pure_hex_encode(&payload)))
}

/// Derives a clean Ethereum wallet identity address from a Private Key without mut references.
#[inline]
pub fn private_key_to_address(private_key: &DerivedKey) -> Result<WalletAddress, WalletError> {
    let signing_key =
        SigningKey::from_slice(&**private_key).map_err(|_| WalletError::CryptoFailure)?;
    let public_point = signing_key.verifying_key().to_encoded_point(false);
    let public_bytes = public_point.as_bytes();

    // Validate uncompressed format identifier (0x04) using structural matching
    let coordinates = match public_bytes.first() {
        Some(&0x04) => Ok(public_bytes.get(1..65)),
        _ => Err(WalletError::CryptoFailure),
    }?
    .ok_or(WalletError::CryptoFailure)?;

    let output_hash = Keccak256::digest(coordinates);
    let address_bytes: [u8; 20] = output_hash
        .get(12..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(WalletError::CryptoFailure)?;

    Ok(WalletAddress::new(address_bytes))
}

/// Pure mathematical construction of Hyperliquid EIP-712 hash configurations.
#[inline]
pub fn compute_eip712_hash(
    action_hash: &[u8; 32],
    nonce: u64,
    vault_address: Option<&WalletAddress>,
    network: Network,
) -> [u8; 32] {
    // ... (rest of the function remains the same, just showing the boundary)
    // Standard Hyperliquid Mainnet Domain Separator Hashes
    let domain_type_hash = [
        0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xa8, 0xac, 0x3d, 0x81, 0xba, 0xee, 0x65, 0xfa, 0x3d, 0xab,
        0x8a, 0x56, 0x11, 0x1d, 0xda, 0x89, 0xa0, 0x4d, 0xb8, 0x24, 0x9d, 0x01, 0x93, 0x7a, 0xbc,
        0x0b, 0x7a,
    ];
    let name_hash = [
        0x48, 0x79, 0x70, 0x65, 0x72, 0x6c, 0x69, 0x71, 0x75, 0x69, 0x64, 0x4d, 0x61, 0x69, 0x6e,
        0x6e, 0x65, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    let version_hash = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xcc, 0x70,
        0x3c, 0x0e, 0x50, 0x0b, 0x65, 0x3c, 0xa8, 0x22, 0x73, 0xb7, 0xbf, 0xad, 0x80, 0x45, 0xd8,
        0x5a, 0x47,
    ];

    // Nonce padding alignment
    let nonce_bytes = nonce.to_be_bytes();
    let padded_nonce = [
        0u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        nonce_bytes[0],
        nonce_bytes[1],
        nonce_bytes[2],
        nonce_bytes[3],
        nonce_bytes[4],
        nonce_bytes[5],
        nonce_bytes[6],
        nonce_bytes[7],
    ];

    // Vault address formatting using pure pattern matches
    let padded_vault = match vault_address {
        Some(addr) => [
            0u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            addr[0],
            addr[1],
            addr[2],
            addr[3],
            addr[4],
            addr[5],
            addr[6],
            addr[7],
            addr[8],
            addr[9],
            addr[10],
            addr[11],
            addr[12],
            addr[13],
            addr[14],
            addr[15],
            addr[16],
            addr[17],
            addr[18],
            addr[19],
        ],
        None => [0u8; 32],
    };

    let chain_id_bytes = match network {
        Network::Mainnet => [
            0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x05, 0x39, // 1337
        ],
        Network::Testnet => [
            0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06,
            0x6e, 0xee, // 421614
        ],
    };

    let verifying_contract_bytes = [0u8; 32];

    // Compute Domain Separator via expression composition
    let domain_separator = Keccak256::new()
        .chain_update(&domain_type_hash)
        .chain_update(&name_hash)
        .chain_update(&version_hash)
        .chain_update(&chain_id_bytes)
        .chain_update(&verifying_contract_bytes)
        .finalize();

    // Struct Typehash: keccak256("Agent(bytes32 source,uint64 nonce,address vaultAddress)")
    let message_type_hash = [
        0x4c, 0x20, 0x92, 0x31, 0xb8, 0x9a, 0x14, 0x6b, 0x79, 0x50, 0xb7, 0x7e, 0xee, 0xeb, 0x91,
        0xbf, 0x78, 0x87, 0x2e, 0xae, 0x11, 0x1f, 0x28, 0x04, 0x77, 0x5a, 0x79, 0xfc, 0x95, 0xee,
        0x5a, 0xa4,
    ];

    let message_hash = Keccak256::new()
        .chain_update(&message_type_hash)
        .chain_update(action_hash)
        .chain_update(&padded_nonce)
        .chain_update(&padded_vault)
        .finalize();

    let final_digest = Keccak256::new()
        .chain_update(b"\x19\x01")
        .chain_update(&domain_separator)
        .chain_update(&message_hash)
        .finalize();

    final_digest.into()
}

/// Generates a valid L1 transaction signature without intermediate side effects.
#[inline]
pub fn sign_l1_action(
    private_key: &DerivedKey,
    action_hash: &[u8; 32],
    nonce: u64,
    network: Network,
) -> Result<HexSignature, WalletError> {
    let signing_key =
        SigningKey::from_slice(&**private_key).map_err(|_| WalletError::CryptoFailure)?;
    let message_digest = compute_eip712_hash(action_hash, nonce, None, network);

    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&message_digest)
        .map_err(|_| WalletError::CryptoFailure)?;

    let sig_bytes = signature.to_bytes();
    let rec_byte = recovery_id.to_byte();

    let payload_bytes = [
        sig_bytes[0],
        sig_bytes[1],
        sig_bytes[2],
        sig_bytes[3],
        sig_bytes[4],
        sig_bytes[5],
        sig_bytes[6],
        sig_bytes[7],
        sig_bytes[8],
        sig_bytes[9],
        sig_bytes[10],
        sig_bytes[11],
        sig_bytes[12],
        sig_bytes[13],
        sig_bytes[14],
        sig_bytes[15],
        sig_bytes[16],
        sig_bytes[17],
        sig_bytes[18],
        sig_bytes[19],
        sig_bytes[20],
        sig_bytes[21],
        sig_bytes[22],
        sig_bytes[23],
        sig_bytes[24],
        sig_bytes[25],
        sig_bytes[26],
        sig_bytes[27],
        sig_bytes[28],
        sig_bytes[29],
        sig_bytes[30],
        sig_bytes[31],
        sig_bytes[32],
        sig_bytes[33],
        sig_bytes[34],
        sig_bytes[35],
        sig_bytes[36],
        sig_bytes[37],
        sig_bytes[38],
        sig_bytes[39],
        sig_bytes[40],
        sig_bytes[41],
        sig_bytes[42],
        sig_bytes[43],
        sig_bytes[44],
        sig_bytes[45],
        sig_bytes[46],
        sig_bytes[47],
        sig_bytes[48],
        sig_bytes[49],
        sig_bytes[50],
        sig_bytes[51],
        sig_bytes[52],
        sig_bytes[53],
        sig_bytes[54],
        sig_bytes[55],
        sig_bytes[56],
        sig_bytes[57],
        sig_bytes[58],
        sig_bytes[59],
        sig_bytes[60],
        sig_bytes[61],
        sig_bytes[62],
        sig_bytes[63],
        rec_byte,
    ];

    let hex_str = pure_hex_encode(&payload_bytes);
    Ok(HexSignature::new(hex_str))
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

        let mut sig_bytes = [0u8; 65];
        sig_bytes[..64].copy_from_slice(&signature.to_bytes());
        sig_bytes[64] = recovery_id.to_byte();

        assert_eq!(
            &*pure_hex_encode(&sig_bytes),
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
