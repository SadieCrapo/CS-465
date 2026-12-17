use std::io::{self, Read, Write};
use std::net::TcpStream;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, Key, KeyInit, Nonce},
};
use rsa::{
    Oaep, PublicKey,
    pkcs8::DecodePublicKey,
    pss::{Signature, VerifyingKey},
    sha2::Sha256,
    signature::Verifier,
};

mod messages;
use messages::{EncryptedMessage, HelloMessage, ServerResponse};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = match TcpStream::connect("127.0.0.1:2222") {
        Ok(stream) => stream,
        Err(_e) => {
            println!("Could not connect to server. Check that it is running");
            return Ok(());
        }
    };
    println!("Connected to server");

    // --- Step 1: send Hello ---
    let mut nonce = [0u8; 32];
    rand::fill(&mut nonce);
    let hello = HelloMessage { signed_message: vec![], pub_key: String::new(), nonce };
    stream.write_all(hello.to_json()?.as_bytes())?;
    println!("Sent hello message");

    // --- Step 2: read + verify server Hello ---
    let mut buffer = [0u8; 4096];
    let bytes_read = stream.read(&mut buffer)?;
    if bytes_read == 0 {
        return Err("server closed the connection".into());
    }
    let server_hello =
        HelloMessage::from_json(std::str::from_utf8(&buffer[..bytes_read])?.to_string())?;
    let public_key = PublicKey::from_public_key_pem(&server_hello.pub_key)?;
    let verifying_key = VerifyingKey::<Sha256>::new(public_key.clone());
    let signature = Signature::try_from(server_hello.signed_message.as_slice())?;
    verifying_key.verify(&nonce, &signature)?;
    println!("Hello exchanged");

    // --- Steps 3 & 4: message loop ---
    loop {
        print!("Enter message: ");
        io::stdout().flush()?;

        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            break; // EOF (Ctrl-D)
        }
        let text = line.trim_end();
        if text == "exit" {
            break;
        }

        // Fresh symmetric key + nonce for every message
        let key = Key::<Aes256Gcm>::generate();
        let aes_nonce = Nonce::<Aes256Gcm>::generate();
        let cipher = Aes256Gcm::new(&key);

        // Encrypt message (AES-GCM) and key (RSA-OAEP), then send
        let ciphertext = cipher
            .encrypt(&aes_nonce, text.as_bytes())
            .map_err(|e| format!("AES-GCM encryption failed: {e}"))?;
        let encrypted_key =
            public_key.encrypt(&mut rand::rng(), Oaep::<Sha256>::new(), key.as_slice())?;

        let enc_msg = EncryptedMessage {
            encrypted_key,
            nonce_bytes: aes_nonce.as_slice().to_vec(),
            ciphertext,
        };
        stream.write_all(enc_msg.to_json()?.as_bytes())?;

        // --- Step 4: read + decrypt the Server Response ---
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return Err("server closed the connection".into());
        }
        let resp = ServerResponse::from_json(std::str::from_utf8(&buffer[..n])?.to_string())?;

        // Same key, but the server's new nonce
        let server_nonce = Nonce::<Aes256Gcm>::try_from(resp.nonce_bytes.as_slice())?;
        let plaintext = cipher
            .decrypt(&server_nonce, resp.encrypted_message.as_slice())
            .map_err(|e| format!("AES-GCM decryption failed: {e}"))?;

        println!("Received: {}", String::from_utf8(plaintext)?);
    }

    Ok(())
}
