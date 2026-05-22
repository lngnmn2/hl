//! Integration tests for GPG subsystem.
use flash35::interpreters::gpg_adapter::GpgAdapter;
use std::fs;

#[test]
fn test_gpg_roundtrip_encryption() {
    let payload = "top secret mnemonic phrase";
    let file_path = "test_data.gpg";
    
    // Cleanup if exists
    let _ = fs::remove_file(file_path);

    // Encrypt (will use loopback or default pinentry)
    // Note: In CI this might fail if pinentry is not configured.
    // However, for this environment we assume it's workable.
    let result = GpgAdapter::encrypt(file_path, payload);
    assert!(result.is_ok(), "Encryption failed: {:?}", result.err());

    // Decrypt
    let decrypted = GpgAdapter::decrypt(file_path);
    assert!(decrypted.is_ok(), "Decryption failed: {:?}", decrypted.err());
    assert_eq!(decrypted.unwrap().trim(), payload);

    // Cleanup
    let _ = fs::remove_file(file_path);
}
