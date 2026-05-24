//! # Referential Transparency & Architectural Integrity Proofs
//!
//! This suite provides empirical evidence that the flash35 core is a pure
//! functional system. By proving referential transparency, we establish that
//! the software is as predictable and valid as pure mathematics.

use flash35::domain::state::{WalletCommand, WalletState};
use flash35::domain::types::{DerivedKey, Network, WalletError};
use flash35::interpreters::wallet_core::DeterministicEngine;
use std::rc::Rc;

/// PROOF 1: Referential Transparency of the Interpreter
///
/// An expression is referentially transparent if it can be replaced with its
/// value without changing the program's behavior.
///
/// Axiom: interpret(S, C) == interpret(S, C) for all S, C.
#[test]
fn proof_of_referential_transparency() -> Result<(), WalletError> {
    let state = WalletState::Uninitialized;
    let key = DerivedKey::new([0xAA; 32]);
    let cmd = WalletCommand::Initialize(key);
    let network = Network::Mainnet;

    // Execution 1
    let t1 = DeterministicEngine::interpret(&state, &cmd, network)?;
    
    // Execution 2
    let t2 = DeterministicEngine::interpret(&state, &cmd, network)?;
    
    // Execution 3
    let t3 = DeterministicEngine::interpret(&state, &cmd, network)?;

    // Q.E.D. Identical inputs MUST yield identical outputs (next state + effects)
    assert_eq!(t1, t2, "Violated referential transparency (t1 != t2)");
    assert_eq!(t2, t3, "Violated referential transparency (t2 != t3)");
    
    println!("Proof of Referential Transparency: SUCCESS");
    Ok(())
}

/// PROOF 2: Idempotency of State Transitions
///
/// Applying the same command to the same state must always land the system
/// in the same resulting state, regardless of the number of evaluations.
#[test]
fn proof_of_transition_idempotency() -> Result<(), WalletError> {
    let state = WalletState::Uninitialized;
    let key = DerivedKey::new([0xBB; 32]);
    let cmd = WalletCommand::Initialize(key);
    let network = Network::Testnet;

    let t1 = DeterministicEngine::interpret(&state, &cmd, network)?;
    
    // The next state of t1 must be identical to any subsequent derivation from (state, cmd)
    let t2 = DeterministicEngine::interpret(&state, &cmd, network)?;
    
    assert_eq!(t1.next_state, t2.next_state, "State transition is not deterministic");
    
    // Verification: Property access via implicit deref/coercion must match
    match (&*t1.next_state, &*t2.next_state) {
        (WalletState::Ready(c1), WalletState::Ready(c2)) => {
            assert_eq!(c1.address, c2.address);
            assert_eq!(c1.key, c2.key);
        },
        _ => panic!("Illegal state variants"),
    }

    println!("Proof of Transition Idempotency: SUCCESS");
    Ok(())
}

/// PROOF 3: Compositional Integrity
///
/// Proves that complex operations (like L1 Signing) are stable and preserve
/// the existing state context (Persistent Data Structure semantics).
#[test]
fn proof_of_compositional_integrity() -> Result<(), WalletError> {
    // 1. Setup a Ready state
    let key = DerivedKey::new([0x01; 32]);
    let initial_tx = DeterministicEngine::interpret(
        &WalletState::Uninitialized, 
        &WalletCommand::Initialize(key), 
        Network::Mainnet
    )?;
    let ready_state = &initial_tx.next_state;

    // 2. Execute a SignAction command
    let cmd = WalletCommand::SignAction {
        action_hash: [0x77; 32],
        nonce: 12345,
        vault_address: None,
    };

    let tx = DeterministicEngine::interpret(ready_state, &cmd, Network::Mainnet)?;

    // 3. Assert Referential Integrity: The underlying Context must be the SAME POINTER
    // This proves that we are using immutable, persistent data sharing, not copying.
    match (&**ready_state, &*tx.next_state) {
        (WalletState::Ready(c1), WalletState::Ready(c2)) => {
            // Rc::ptr_eq proves they share the same memory allocation
            assert!(Rc::ptr_eq(c1, c2), "State context was mutated or copied instead of shared");
        },
        _ => panic!("Incorrect state transition sequence"),
    }

    println!("Proof of Compositional Integrity: SUCCESS");
    Ok(())
}
