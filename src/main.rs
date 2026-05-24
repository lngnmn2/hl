//! # Hyperliquid Trading Assistant REPL
//! Imperative shell orchestrating the pure functional core for live trading.
#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use clap::Parser;
use flash35::domain::crypto::{derive_hd_path_recursively, mnemonic_to_seed, pure_hex_encode};
use flash35::domain::state::{WalletCommand, WalletState, WalletEffect};
use flash35::domain::types::{Network, WalletError};
use flash35::interpreters::wallet_core::{DeterministicEngine, Transition};
use flash35::interpreters::hyperliquid_adapter::HyperliquidClient;
use flash35::interpreters::gpg_adapter::GpgAdapter;
use std::io::{self, Write};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Use Hyperliquid Testnet instead of Mainnet
    #[arg(short, long, default_value_t = false)]
    testnet: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let network = if args.testnet { Network::Testnet } else { Network::Mainnet };
    let hl_client = HyperliquidClient::new(network);
    
    println!("--- Hyperliquid Trading Assistant REPL ---");
    println!("Network: {:?}", network);
    println!("Commands: help, create, restore <mnemonic>, load, balance, meta, ping, authorize <agent_mnemonic>, exit");

    let mut current_state = WalletState::Uninitialized;

    loop {
        print!("> ");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let line = input.trim();

        if line == "exit" || line == "quit" {
            break;
        }

        match process_command(line, &current_state, network, &hl_client).await {
            Ok(transition) => {
                current_state = (*transition.next_state).clone();
                for effect in transition.effects.iter() {
                    match effect {
                        WalletEffect::MnemonicGenerated { mnemonic } => {
                            println!("New mnemonic generated! Store it safely.");
                            println!("Mnemonic: {}", &**mnemonic);
                        }
                        WalletEffect::IdentityEstablished { address } => {
                            println!("Identity established: 0x{}", pure_hex_encode(&**address));
                        }
                        WalletEffect::ActionSigned { signature } => {
                            println!("Action signed: 0x{}", &**signature);
                        }
                        WalletEffect::DataExported { kind, payload } => {
                            let file_name = match &**kind {
                                "mnemonic" => "seed-phrase.txt.gpg",
                                "private-key" => "private-key.txt.gpg",
                                _ => "unknown.gpg",
                            };
                            println!("Exporting {} to {} (GPG)...", kind, file_name);
                            if let Err(e) = GpgAdapter::encrypt(file_name, payload) {
                                println!("Failed to export {}: {}", kind, e);
                            }
                        }
                        WalletEffect::AgentAuthorized { agent_address } => {
                            println!("Agent authorized: 0x{}", pure_hex_encode(&**agent_address));
                        }
                        WalletEffect::Terminated => println!("Terminal state reached."),
                    }
                }
            }
            Err(e) => println!("Error: {}", e),
        }
    }

    Ok(())
}

async fn process_command(
    line: &str,
    state: &WalletState,
    network: Network,
    hl_client: &HyperliquidClient,
) -> Result<Transition, WalletError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["create"] => {
            DeterministicEngine::interpret(state, &WalletCommand::Create, network)
        }
        ["restore", mnemonic_parts @ ..] => {
            let phrase = mnemonic_parts.join(" ");
            let mnemonic = flash35::domain::types::MnemonicString::try_new(Rc::from(phrase))?;
            DeterministicEngine::interpret(state, &WalletCommand::Restore(mnemonic), network)
        }
        ["load"] => {
            println!("Loading private key from private-key.txt.gpg...");
            let pk_hex = GpgAdapter::decrypt("private-key.txt.gpg")?;
            let pk_bytes = hex::decode(pk_hex.trim()).map_err(|_| WalletError::CryptoFailure)?;
            let key_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| WalletError::CryptoFailure)?;
            let key = flash35::domain::types::DerivedKey::new(key_arr);
            DeterministicEngine::interpret(state, &WalletCommand::Initialize(key), network)
        }
        ["balance"] => {
            if let WalletState::Ready(ctx) = state {
                let address_hex = format!("0x{}", pure_hex_encode(&*ctx.address));
                let user_state = hl_client.get_user_state(&address_hex).await?;
                println!("User State for {}:", address_hex);
                println!("{}", serde_json::to_string_pretty(&user_state).unwrap_or_default());
            } else {
                println!("Wallet not initialized. Use 'restore <mnemonic>' first.");
            }
            Ok(Transition { next_state: Rc::new(state.clone()), effects: Rc::from([]) })
        }
        ["ping"] => {
            println!("Pinging {}...", network.name());
            let _ = hl_client.get_meta().await?;
            println!("Pong! Network is reachable.");
            Ok(Transition { next_state: Rc::new(state.clone()), effects: Rc::from([]) })
        }
        ["meta"] => {
            println!("Fetching Metadata for {}...", network.name());
            let meta = hl_client.get_meta().await?;
            if let Some(universe) = meta.get("universe") {
                println!("Connected. Universe contains {} assets.", universe.as_array().map_or(0, |a| a.len()));
                if let Some(first) = universe.get(0) {
                    println!("First asset: {}", first.get("name").and_then(|v| v.as_str()).unwrap_or("unknown"));
                }
            }
            Ok(Transition { next_state: Rc::new(state.clone()), effects: Rc::from([]) })
        }
        ["authorize", agent_mnemonic_parts @ ..] => {
            let phrase = agent_mnemonic_parts.join(" ");
            let mnemonic = flash35::domain::types::MnemonicString::try_new(Rc::from(phrase))?;
            let seed = mnemonic_to_seed(&mnemonic, "");
            let agent_key = derive_hd_path_recursively(&seed)?;
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| WalletError::CryptoFailure)?.as_millis() as u64;
            
            DeterministicEngine::interpret(state, &WalletCommand::AuthorizeAgent { agent_key, nonce }, network)
        }
        ["help"] => {
            println!("Available commands:");
            println!("  create                     - Generate a new wallet and save to GPG");
            println!("  restore <12/24 words>      - Restore wallet from mnemonic and save to GPG");
            println!("  load                       - Load private key from private-key.txt.gpg");
            println!("  balance                    - Fetch user balance/state from network");
            println!("  meta                       - Fetch exchange metadata");
            println!("  ping                       - Verify network reachability");
            println!("  authorize <agent_mnemonic> - Authorize an agent key for trading");
            println!("  exit                       - Exit the REPL");
            Ok(Transition { next_state: Rc::new(state.clone()), effects: Rc::from([]) })
        }
        _ => {
            if line.is_empty() {
                Ok(Transition { next_state: Rc::new(state.clone()), effects: Rc::from([]) })
            } else {
                Err(WalletError::UnhandledCommandForState)
            }
        }
    }
}
