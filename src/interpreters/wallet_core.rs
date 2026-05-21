//! # Homomorphism Interpreter Engine
//! Evaluates the core state transition function using exhaustive pattern matching expressions.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::domain::crypto::{private_key_to_address, sign_l1_action};
use crate::domain::state::{ActiveContext, WalletCommand, WalletEffect, WalletState};
use crate::domain::types::{Network, WalletError};
use std::rc::Rc;

/// Sealed state translation block representing the total outcome of an execution cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// Next state representation.
    pub next_state: Rc<WalletState>,
    /// Array containing side-effect descriptors.
    pub effects: Rc<[WalletEffect]>,
}

/// Unified deterministic execution context engine.
#[derive(Debug, Clone, Copy)]
pub struct DeterministicEngine;

impl DeterministicEngine {
    /// Pure state transition interpreter with comprehensive structural pattern matching.
    #[inline]
    pub fn interpret(
        current_state: &WalletState,
        command: &WalletCommand,
        network: Network,
    ) -> Result<Transition, WalletError> {
        match (current_state, command) {
            (WalletState::Uninitialized, WalletCommand::Initialize(key)) => {
                let address = private_key_to_address(key)?;
                let next_ctx = Rc::new(ActiveContext { key: *key, address });
                Ok(Transition {
                    next_state: Rc::new(WalletState::Ready(next_ctx)),
                    effects: Rc::from([WalletEffect::IdentityEstablished { address }]),
                })
            }

            (WalletState::Ready(ctx), WalletCommand::SignAction { action_hash, nonce }) => {
                let signature = sign_l1_action(&ctx.key, action_hash, *nonce, network)?;
                Ok(Transition {
                    next_state: Rc::new(WalletState::Ready(Rc::clone(ctx))),
                    effects: Rc::from([WalletEffect::ActionSigned { signature }]),
                })
            }

            (WalletState::Ready(_), WalletCommand::Evacuate) => Ok(Transition {
                next_state: Rc::new(WalletState::Closed),
                effects: Rc::from([WalletEffect::Terminated]),
            }),

            _ => Err(WalletError::UnhandledCommandForState),
        }
    }
}

// =========================================================================
// GLASS BOX TESTS (Interpreter Structural Invariants)
// =========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::types::DerivedKey;

    #[test]
    fn should_transition_cleanly_to_ready_on_initialization() -> Result<(), WalletError> {
        let mut mock_bytes = [0u8; 32];
        mock_bytes[30] = 0x12;
        let key = DerivedKey::new(mock_bytes);

        let tx = DeterministicEngine::interpret(
            &WalletState::Uninitialized,
            &WalletCommand::Initialize(key),
            Network::Mainnet,
        )?;
        match &*tx.next_state {
            WalletState::Ready(ctx) => assert_eq!(ctx.key, key),
            _ => panic!("Illegal state variant generated"),
        }
        Ok(())
    }
    #[test]
    fn should_transition_cleanly_to_ready_on_initialization1() -> Result<(), WalletError> {
        let mock_bytes = [0x01; 32];
        let key = DerivedKey::new(mock_bytes);

        let tx = DeterministicEngine::interpret(
            &WalletState::Uninitialized,
            &WalletCommand::Initialize(key),
            Network::Mainnet,
        )?;
        match &*tx.next_state {
            WalletState::Ready(ctx) => assert_eq!(ctx.key, key),
            _ => panic!("Illegal state variant generated"),
        }
        Ok(())
    }
}
