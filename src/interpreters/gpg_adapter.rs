//! # GPG2 Subsystem Adapter (Imperative Shell)
//! Orchestrates secure on-disk persistence via subprocess invocation of gpg2.
use crate::domain::types::WalletError;
use std::process::{Command, Stdio};
use std::io::Write;

/// Sealed GPG utility wrapper.
#[derive(Debug, Clone, Copy)]
pub struct GpgAdapter;

impl GpgAdapter {
    /// Encrypts a payload to a target file using gpg2.
    /// Uses symmetric encryption with aes256 by default.
    pub fn encrypt(file_path: &str, payload: &str) -> Result<(), WalletError> {
        let mut child = Command::new("gpg2")
            .args([
                "--symmetric",
                "--cipher-algo", "AES256",
                "--batch",
                "--yes",
                "--output", file_path,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| WalletError::GpgPipelineFailure)?;

        let mut stdin = child.stdin.take().ok_or(WalletError::GpgPipelineFailure)?;
        stdin.write_all(payload.as_bytes()).map_err(|_| WalletError::GpgPipelineFailure)?;
        drop(stdin);

        let status = child.wait().map_err(|_| WalletError::GpgPipelineFailure)?;
        if status.success() {
            Ok(())
        } else {
            Err(WalletError::GpgPipelineFailure)
        }
    }

    /// Decrypts a payload from a target file using gpg2.
    pub fn decrypt(file_path: &str) -> Result<String, WalletError> {
        let output = Command::new("gpg2")
            .args([
                "--decrypt",
                "--batch",
                "--quiet",
                file_path,
            ])
            .output()
            .map_err(|_| WalletError::GpgPipelineFailure)?;

        if output.status.success() {
            String::from_utf8(output.stdout).map_err(|_| WalletError::CryptoFailure)
        } else {
            Err(WalletError::GpgPipelineFailure)
        }
    }
}
