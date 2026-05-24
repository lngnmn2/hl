//! # Network Verification Utility
//! Performs live connectivity checks against Hyperliquid Mainnet and Testnet.
use flash35::domain::types::Network;
use flash35::interpreters::hyperliquid_adapter::HyperliquidClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Verifying Hyperliquid Network Connectivity...");
    
    for network in [Network::Mainnet, Network::Testnet] {
        print!("Testing {:?}... ", network);
        let client = HyperliquidClient::new(network);
        match client.get_meta().await {
            Ok(_) => println!("SUCCESS"),
            Err(e) => println!("FAILED: {}", e),
        }
    }
    
    Ok(())
}
