//! # Homomorphism Interpreter Engine
//! Evaluates the core state transition function using exhaustive pattern matching expressions.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::domain::crypto::{derive_hd_path_recursively, mnemonic_to_seed, private_key_to_address, sign_l1_action, pure_hex_encode};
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
            (WalletState::Uninitialized, WalletCommand::Create) => match crate::domain::crypto::generate_mnemonic() {
                Ok(mnemonic) => match mnemonic_to_seed(&mnemonic, "") {
                    seed => match derive_hd_path_recursively(&seed) {
                        Ok(key) => match private_key_to_address(&key) {
                            Ok(address) => match mnemonic_to_seed(&mnemonic, "") {
                                // Verification Step: Immediate restoration dry-run
                                v_seed => match derive_hd_path_recursively(&v_seed) {
                                    Ok(v_key) => match (v_key == key, private_key_to_address(&v_key)) {
                                        (true, Ok(v_address)) if v_address == address => match Rc::new(ActiveContext { key, address }) {
                                            next_ctx => match pure_hex_encode(&*key) {
                                                key_hex => Ok(Transition {
                                                    next_state: Rc::new(WalletState::Ready(next_ctx)),
                                                    effects: Rc::from([
                                                        WalletEffect::MnemonicGenerated { mnemonic: mnemonic.clone() },
                                                        WalletEffect::IdentityEstablished { address },
                                                        WalletEffect::DataExported { 
                                                            kind: Rc::from("mnemonic"), 
                                                            payload: Rc::from((*mnemonic).to_string()) 
                                                        },
                                                        WalletEffect::DataExported { 
                                                            kind: Rc::from("private-key"), 
                                                            payload: Rc::from((*key_hex).to_string()) 
                                                        },
                                                    ]),
                                                })
                                            }
                                        },
                                        _ => Err(WalletError::CryptoFailure),
                                    },
                                    Err(e) => Err(e),
                                }
                            },
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    }
                },
                Err(e) => Err(e),
            }

            (WalletState::Uninitialized, WalletCommand::Initialize(key)) => match private_key_to_address(key) {
                Ok(address) => match Rc::new(ActiveContext { key: *key, address }) {
                    next_ctx => Ok(Transition {
                        next_state: Rc::new(WalletState::Ready(next_ctx)),
                        effects: Rc::from([WalletEffect::IdentityEstablished { address }]),
                    })
                },
                Err(e) => Err(e),
            }

            (WalletState::Uninitialized, WalletCommand::Restore(mnemonic)) => match mnemonic_to_seed(mnemonic, "") {
                seed => match derive_hd_path_recursively(&seed) {
                    Ok(key) => match private_key_to_address(&key) {
                        Ok(address) => match Rc::new(ActiveContext { key, address }) {
                            next_ctx => match pure_hex_encode(&*key) {
                                key_hex => Ok(Transition {
                                    next_state: Rc::new(WalletState::Ready(next_ctx)),
                                    effects: Rc::from([
                                        WalletEffect::IdentityEstablished { address },
                                        WalletEffect::DataExported { 
                                            kind: Rc::from("mnemonic"), 
                                            payload: Rc::from((*mnemonic).to_string()) 
                                        },
                                        WalletEffect::DataExported { 
                                            kind: Rc::from("private-key"), 
                                            payload: Rc::from((*key_hex).to_string()) 
                                        },
                                    ]),
                                })
                            }
                        },
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }

            (WalletState::Ready(ctx), WalletCommand::SignAction { action_hash, nonce, vault_address: _ }) => {
                match sign_l1_action(&ctx.key, action_hash, *nonce, network) {
                    Ok(signature) => Ok(Transition {
                        next_state: Rc::new(WalletState::Ready(Rc::clone(ctx))),
                        effects: Rc::from([WalletEffect::ActionSigned { signature }]),
                    }),
                    Err(e) => Err(e),
                }
            }

            (WalletState::Ready(ctx), WalletCommand::AuthorizeAgent { agent_key, nonce }) => {
                match private_key_to_address(agent_key) {
                    Ok(agent_address) => match crate::domain::crypto::sign_user_signed_action(&ctx.key, &agent_address, "", *nonce, network) {
                        Ok(signature) => Ok(Transition {
                            next_state: Rc::new(WalletState::Ready(Rc::clone(ctx))),
                            effects: Rc::from([
                                WalletEffect::AgentAuthorized { agent_address },
                                WalletEffect::ActionSigned { signature }
                            ]),
                        }),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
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
#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::types::{DerivedKey, MnemonicString};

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
    fn should_restore_from_mnemonic_equivalence() -> Result<(), WalletError> {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = MnemonicString::try_new(Rc::from(phrase))?;
        
        let tx = DeterministicEngine::interpret(
            &WalletState::Uninitialized,
            &WalletCommand::Restore(mnemonic),
            Network::Mainnet,
        )?;
        
        let expected_addr = [
            0x98, 0x58, 0xef, 0xfd, 0x23, 0x2b, 0x40, 0x33, 0xe4, 0x7d, 0x90, 0x00, 0x3d, 0x41, 0xec, 0x34,
            0xec, 0xae, 0xda, 0x94,
        ];
        
        match &*tx.next_state {
            WalletState::Ready(ctx) => assert_eq!(&*ctx.address, &expected_addr),
            _ => panic!("Restoration failed to reach Ready state"),
        }
        Ok(())
    }
}
