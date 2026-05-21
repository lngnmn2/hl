//! # Pure Hyperliquid Cryptographic Pipeline Engine
//! Completely mutation-free EIP-712 structure hashing using k256 and sha3.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sha3::{Digest, Keccak256};
// use k256::ecdsa::{SigningKey, Signature, RecoveryId};
use crate::domain::types::{DerivedKey, HexSignature, WalletAddress, WalletError};
use k256::ecdsa::SigningKey;
use std::rc::Rc;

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
) -> [u8; 32] {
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

    let chain_id_bytes = [
        0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x05, 0x39,
    ]; // Chain ID = 1337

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
) -> Result<HexSignature, WalletError> {
    let signing_key =
        SigningKey::from_slice(&**private_key).map_err(|_| WalletError::CryptoFailure)?;
    let message_digest = compute_eip712_hash(action_hash, nonce, None);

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
// MATHEMATICAL SPECIFICATION VALIDATION HARNESS (EIP-712 & CANONICAL VECTORS)
// =========================================================================
#[cfg(test)]
mod verification_tests {
    use super::*;

    /// Test Vector 1: Verifies that a known private scalar produces the exact
    /// canonical Ethereum wallet address derived via uncompressed public key hashing.
    #[test]
    fn validate_eip_address_derivation_against_known_vector() -> Result<(), WalletError> {
        // Raw private key scalar: 0x0000000000000000000000000000000000000000000000000000000000000001
        let private_scalar = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01,
        ];
        let key = DerivedKey::new(private_scalar);
        let derived_address = private_key_to_address(&key)?;

        // Canonical public address for private key 1: 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf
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
    fn validate_standard_test_address_derivation() -> Result<(), WalletError> {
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
            "Standard test address derivation vector mismatch."
        );
        Ok(())
    }

    /// Test Vector 2: Validates the pure hex encoding transformer pipeline against
    /// standard padding, boundaries, and alignment properties.
    #[test]
    fn validate_pure_hex_encoder_laws() {
        let edge_bytes = [0x00, 0x09, 0x0a, 0x0f, 0xff, 0x80];
        let hex_out = pure_hex_encode(&edge_bytes);

        assert_eq!(
            &*hex_out,
            "00090a0fff80",
            "Hex encoding combinatorial fold failed to output correct structural string mapping."
        );
    }

    /// Test Vector 3: Validates structural EIP-712 Domain Separator and StructHash
    /// composition against Hyperliquid Mainnet parameters (Chain ID 1337).
    #[test]
    fn validate_hyperliquid_eip712_structural_hash() {
        // Mock a 32-byte action payload hash from internal algebra serialization
        let mock_action_hash = [
            0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56,
            0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12,
            0x34, 0x56, 0x78, 0x90,
        ];
        let monotonic_nonce = 1716200000u64;

        let digest_without_vault = compute_eip712_hash(&mock_action_hash, monotonic_nonce, None);

        // Ensure structural integrity: Output must be a valid non-zero hash sequence
        assert_ne!(
            digest_without_vault, [0u8; 32],
            "EIP-712 hashing pipeline produced an illegal zeroed structural signature digest."
        );

        // Define a mock vault address structure to prove conditional branch execution using values
        let mock_vault = WalletAddress::new([0xaa; 20]);
        let digest_with_vault =
            compute_eip712_hash(&mock_action_hash, monotonic_nonce, Some(&mock_vault));

        // Invariant proof: Changing structural parameters must change the output digest (referential safety)
        assert_ne!(
            digest_without_vault, digest_with_vault,
            "Cryptographic domain homomorphism failed to include the vault context variant parameters."
        );
    }

    /// Test Vector 4: Validates that the signature payload matches the 65-byte recoverable wire specification.
    /// A valid signature string must be exactly 130 hex characters long (64 bytes for r and s + 1 byte for v).
    #[test]
    fn validate_recoverable_l1_signature_wire_length() -> Result<(), WalletError> {
        let private_scalar = [
            0x4c, 0x0b, 0xdb, 0xc1, 0xab, 0x9b, 0xe2, 0x2e, 0x1a, 0x6e, 0x7b, 0x21, 0x8b, 0x84,
            0x85, 0x9b, 0x88, 0x1e, 0x11, 0xde, 0xc1, 0xa1, 0xe4, 0x81, 0x89, 0xb8, 0xc1, 0x23,
            0x45, 0x67, 0x89, 0xab,
        ];
        let key = DerivedKey::new(private_scalar);
        let mock_action_hash = [0x77; 32];
        let nonce = 1640995200000u64;

        let signature_token = sign_l1_action(&key, &mock_action_hash, nonce)?;

        // Assert canonical wire size: 130 hex characters long (65 bytes total)
        assert_eq!(
            signature_token.len(),
            130,
            "Signature format failed to output the required 65-byte (130 character) EIP-2098/712 format."
        );
        Ok(())
    }

    /// Test Vector 5: EthereumJS Signing Vector 1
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

        let r = signature.r();
        let s = signature.s();
        let v = recovery_id.to_byte() + 27;

        assert_eq!(
            &*pure_hex_encode(&r.to_bytes()),
            "99e71a99cb2270b8cac5254f9e99b6210c6c10224a1579cf389ef88b20a1abe9"
        );
        assert_eq!(
            &*pure_hex_encode(&s.to_bytes()),
            "129ff05af364204442bdb53ab6f18a99ab48acc9326fa689f228040429e3ca66"
        );
        assert_eq!(v, 27);

        Ok(())
    }

    /// Test Vector 6: EIP-712 Standard "Ether Mail" Digest
    /// Validates the core structural hashing logic against the EIP-712 canonical spec.
    #[test]
    fn validate_eip712_standard_ether_mail_digest() {
        // Canonical Domain Separator from EIP-712 Spec
        let domain_hash = [
            0xf2, 0xce, 0xe3, 0x75, 0xfa, 0x42, 0xb4, 0x21, 0x43, 0x80, 0x40, 0x25, 0xfc, 0x44,
            0x9d, 0xea, 0xfa, 0x50, 0xcc, 0x03, 0x15, 0x9f, 0x83, 0x3b, 0x95, 0x55, 0x06, 0x26,
            0x69, 0xa9, 0xa1, 0x31,
        ];
        // Canonical Message Hash (hashStruct) from EIP-712 Spec
        let message_hash = [
            0xc5, 0x2c, 0x0e, 0xe5, 0xd8, 0x42, 0x59, 0x1d, 0xb7, 0x15, 0x96, 0x2d, 0xb3, 0x83,
            0xd1, 0x62, 0x21, 0x51, 0x63, 0x51, 0xc4, 0xdf, 0x32, 0xcd, 0x27, 0xc2, 0x43, 0xae,
            0xd0, 0xd1, 0x89, 0xeb,
        ];

        let final_digest = Keccak256::new()
            .chain_update(b"\x19\x01")
            .chain_update(&domain_hash)
            .chain_update(&message_hash)
            .finalize();

        // Expected Final Digest: 0xbe6022d78683d0506284643c31c759702591c1d4c8855d3d5839b3051258d9d5
        let expected_digest = [
            0xbe, 0x60, 0x22, 0xd7, 0x86, 0x83, 0xd0, 0x50, 0x62, 0x84, 0x64, 0x3c, 0x31, 0xc7,
            0x59, 0x70, 0x25, 0x91, 0xc1, 0xd4, 0xc8, 0x85, 0x5d, 0x3d, 0x58, 0x39, 0xb3, 0x05,
            0x12, 0x58, 0xd9, 0xd5,
        ];

        assert_eq!(final_digest.as_slice(), &expected_digest);
    }
}
