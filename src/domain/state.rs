//! # Pure State Machine Definitions
//! Declarative, memory-safe data layers managing the client lifecycle.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::domain::types::{DerivedKey, HexSignature, MnemonicString, WalletAddress};
use std::rc::Rc;

/// Closed ADT for all incoming instructions within the client runtime domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletCommand {
    /// Generates a new random wallet with a mnemonic phrase.
    Create,
    /// Bootstraps the application state with a private key.
    Initialize(DerivedKey),
    /// Restores the wallet from a mnemonic seed phrase.
    Restore(MnemonicString),
    /// Triggers an L1 transaction signature step.
    SignAction {
        /// Precalculated 32-byte action hash.
        action_hash: [u8; 32],
        /// Strict monotonic sequence parameter.
        nonce: u64,
        /// Optional vault address context.
        vault_address: Option<WalletAddress>,
    },
    /// Authorizes a specific agent key for trading.
    AuthorizeAgent {
        /// The agent's derived private key.
        agent_key: DerivedKey,
        /// Strict monotonic sequence parameter.
        nonce: u64,
    },
    /// Clean terminal lifecycle step.
    Evacuate,
}

/// Closed ADT for outbound side-effect notifications emitted by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletEffect {
    /// Emitted when a new mnemonic is generated.
    MnemonicGenerated {
        /// The generated mnemonic phrase.
        mnemonic: MnemonicString,
    },
    /// Emitted upon loading private key identity parameters.
    IdentityEstablished {
        /// Verified Ethereum address.
        address: WalletAddress,
    },
    /// Emitted upon generating a valid transaction signature.
    ActionSigned {
        /// Verifiable hex signature payload.
        signature: HexSignature,
    },
    /// Emitted when sensitive data is exported for storage.
    DataExported {
        /// Type of data being exported (e.g. "mnemonic", "private-key")
        kind: Rc<str>,
        /// The raw string payload to be persisted.
        payload: Rc<str>,
    },
    /// Emitted upon successful agent authorization.
    AgentAuthorized {
        /// The authorized agent's identity.
        agent_address: WalletAddress,
    },
    /// Terminal closure state token.
    Terminated,
}

/// Struct containing the current context variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveContext {
    /// User private key wrapper.
    pub key: DerivedKey,
    /// Derived target address.
    pub address: WalletAddress,
}

/// Pure finite state machine representation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WalletState {
    /// Uninitialized yet
    #[default]
    Uninitialized,
    /// Ready
    Ready(Rc<ActiveContext>),
    /// Closed
    Closed,
}
