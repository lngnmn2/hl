//! # Hyperliquid Network Adapter (Imperative Shell)
//! Handles HTTP interactions with the Hyperliquid API.
use crate::domain::types::{Network, WalletError};

/// Client for the Hyperliquid REST API.
#[derive(Debug)]
pub struct HyperliquidClient {
    client: reqwest::Client,
    base_url: String,
}

impl HyperliquidClient {
    /// Constructs a new client for the specified network.
    pub fn new(network: Network) -> Self {
        let base_url = match network {
            Network::Mainnet => "https://api.hyperliquid.xyz".to_string(),
            Network::Testnet => "https://api.hyperliquid-testnet.xyz".to_string(),
        };
        Self {
            client: reqwest::Client::new(),
            base_url,
        }
    }

    /// Fetches the exchange metadata (coins, decimals, etc).
    pub async fn get_meta(&self) -> Result<serde_json::Value, WalletError> {
        let url = format!("{}/info", self.base_url);
        let payload = serde_json::json!({ "type": "meta" });
        self.client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|_| WalletError::CryptoFailure)?
            .json()
            .await
            .map_err(|_| WalletError::CryptoFailure)
    }

    /// Fetches user state (balances, positions, etc).
    pub async fn get_user_state(&self, user_address: &str) -> Result<serde_json::Value, WalletError> {
        let url = format!("{}/info", self.base_url);
        let payload = serde_json::json!({ "type": "clearinghouseState", "user": user_address });
        self.client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|_| WalletError::CryptoFailure)?
            .json()
            .await
            .map_err(|_| WalletError::CryptoFailure)
    }
}
