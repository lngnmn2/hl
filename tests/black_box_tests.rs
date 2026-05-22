//! Back box tests
//! must passs

use flash35::domain::state::{WalletCommand, WalletEffect, WalletState};
use flash35::domain::types::{DerivedKey, Network, WalletError};
use flash35::interpreters::wallet_core::DeterministicEngine;

#[test]
fn verification_of_complete_hyperliquid_pipeline_laws() -> Result<(), WalletError> {
    // Phase 1: Engine Initialization & Context Onboarding
    let mut initial_vector = [0u8; 32];
    initial_vector[31] = 0xEE;
    let key = DerivedKey::new(initial_vector);

    let state_0 = WalletState::Uninitialized;
    let cmd_0 = WalletCommand::Initialize(key);

    let tx_0 = DeterministicEngine::interpret(&state_0, &cmd_0, Network::Mainnet)?;

    let onboarding_address = match tx_0.effects.get(0).ok_or(WalletError::CryptoFailure)? {
        WalletEffect::IdentityEstablished { address } => Ok(*address),
        _ => Err(WalletError::InvalidStateTransition),
    }?;

    assert_eq!(onboarding_address.len(), 20);

    // Phase 2: Action Signature Generation and Invariant Verification
    let mock_action_payload_hash = [0x55; 32];
    let monotonic_sequence_nonce = 1716200000u64;
    let cmd_1 = WalletCommand::SignAction {
        action_hash: mock_action_payload_hash,
        nonce: monotonic_sequence_nonce,
        vault_address: None,
    };

    let tx_1 = DeterministicEngine::interpret(&tx_0.next_state, &cmd_1, Network::Mainnet)?;

    // Assert total state persistence via pointer comparisons
    assert_eq!(tx_0.next_state, tx_1.next_state);

    let generated_sig = match tx_1.effects.get(0).ok_or(WalletError::CryptoFailure)? {
        WalletEffect::ActionSigned { signature } => Ok(signature.clone()),
        _ => Err(WalletError::InvalidStateTransition),
    }?;

    // Verifying standard 65-byte recoverable string wire size (130 hex characters)
    assert_eq!(generated_sig.len(), 130);

    // Phase 3: Orderly State Termination
    let tx_exit =
        DeterministicEngine::interpret(&tx_1.next_state, &WalletCommand::Evacuate, Network::Mainnet)?;
    assert_eq!(&*tx_exit.next_state, &WalletState::Closed);

    Ok(())
}
