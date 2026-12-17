use std::error::Error;
use std::fs;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Nonce},
};

use sha2::Sha256;

// PBKDF2-HMAC-SHA256, 600,000 rounds -> 32-byte password key.
fn derive_password_key(password: &str, salt: &[u8]) -> [u8; 32] {
    pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), salt, 600_000)
}

#[derive(Debug)]
struct Vault {
    username: String,
    salt: Vec<u8>,         // 16 bytes
    key_nonce: Vec<u8>,    // 12 bytes
    wrapped_key: Vec<u8>,  // 48 bytes = 32-byte vault key + 16-byte GCM tag
    vault_nonce: Vec<u8>,  // 12 bytes
    vault: Vec<u8>,        // variable length
}

// Decode one lowercase-hex field into bytes.
fn hex(field: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    base16ct::lower::decode_vec(field).map_err(|e| format!("hex decode failed: {e}").into())
}

fn parse_vault(line: &str) -> Result<Vault, Box<dyn Error>> {
    let fields: Vec<&str> = line.trim().split(':').collect();
    if fields.len() != 6 {
        return Err(format!("expected 6 fields, got {}", fields.len()).into());
    }
    Ok(Vault {
        username: fields[0].to_string(),
        salt: hex(fields[1])?,
        key_nonce: hex(fields[2])?,
        wrapped_key: hex(fields[3])?,
        vault_nonce: hex(fields[4])?,
        vault: hex(fields[5])?,
    })
}

// Returns the decrypted vault contents if `password` is correct, else None.
fn try_password(v: &Vault, password: &str) -> Option<Vec<u8>> {
    let password_key = derive_password_key(password, &v.salt);

    // Unwrap the vault key — this is the oracle: wrong password => tag fails => None.
    let cipher = Aes256Gcm::new_from_slice(&password_key).ok()?;
    let key_nonce = Nonce::<Aes256Gcm>::try_from(v.key_nonce.as_slice()).ok()?;
    let vault_key = cipher.decrypt(&key_nonce, v.wrapped_key.as_slice()).ok()?;

    // Right password: decrypt the vault itself.
    let vault_cipher = Aes256Gcm::new_from_slice(&vault_key).ok()?;
    let vault_nonce = Nonce::<Aes256Gcm>::try_from(v.vault_nonce.as_slice()).ok()?;
    vault_cipher.decrypt(&vault_nonce, v.vault.as_slice()).ok()
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("Practice vault:");

    let practice_vaults = fs::read_to_string("practice/vaults")?;
    let line = practice_vaults.lines().next().ok_or("no vault found")?;
    let v = parse_vault(line)?;

    // Step 1 check: field sizes and the username
    println!("  username:    {}", v.username);
    println!("  salt:        {} bytes", v.salt.len());
    println!("  key_nonce:   {} bytes", v.key_nonce.len());
    println!("  wrapped_key: {} bytes", v.wrapped_key.len());
    println!("  vault_nonce: {} bytes", v.vault_nonce.len());
    println!("  vault:       {} bytes", v.vault.len());

    // Practice folder has the matching password for the practice vault.
    let practice_passwords = fs::read_to_string("practice/passwords")?;
    let password = practice_passwords.lines().next().ok_or("no password found")?.trim();

    let password_key = derive_password_key(password, &v.salt);

    println!("  password:     {}", password);
    println!("  password_key: {}", base16ct::lower::encode_string(&password_key));

    // Build an AES-256-GCM cipher from the password key, then unwrap the vault key.
    let cipher = Aes256Gcm::new_from_slice(&password_key)
        .map_err(|e| format!("bad key length: {e}"))?;
    let key_nonce = Nonce::<Aes256Gcm>::try_from(v.key_nonce.as_slice())?;

    let vault_key = cipher
        .decrypt(&key_nonce, v.wrapped_key.as_slice())
        .map_err(|e| format!("could not unwrap vault key (wrong password?): {e}"))?;

    println!(
        "  vault_key:    {} ({} bytes)",
        base16ct::lower::encode_string(&vault_key),
        vault_key.len()
    );

    // Step 4: decrypt the vault itself with the unwrapped vault key.
    let vault_cipher = Aes256Gcm::new_from_slice(&vault_key)
        .map_err(|e| format!("bad vault key length: {e}"))?;
    let vault_nonce = Nonce::<Aes256Gcm>::try_from(v.vault_nonce.as_slice())?;

    let plaintext = vault_cipher
        .decrypt(&vault_nonce, v.vault.as_slice())
        .map_err(|e| format!("could not decrypt vault: {e}"))?;

    // Step 5: print the username and the decrypted contents.
    let contents = String::from_utf8_lossy(&plaintext);
    println!("  username: {}", v.username);
    println!("  contents:\n{contents}");

    println!("Breach vaults:");

    let breach_vaults = fs::read_to_string("breach/vaults")?;
    let breach_passwords = fs::read_to_string("breach/passwords")?;
    let passwords: Vec<&str> = breach_passwords.lines().map(str::trim).collect();

    for line in breach_vaults.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v = parse_vault(line)?;

        let mut cracked = false;
        for &password in &passwords {
            if let Some(plaintext) = try_password(&v, password) {
                println!("[+] {} cracked with \"{}\":", v.username, password);
                println!("{}", String::from_utf8_lossy(&plaintext));
                cracked = true;
                break; // stop at the first working password for this vault
            }
        }
        if !cracked {
            println!("[-] {} — no password matched", v.username);
        }
    }

    Ok(())
}
