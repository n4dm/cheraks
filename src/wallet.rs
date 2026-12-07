use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, fs, path::Path};

const WALLET_FORMAT_VERSION: u32 = 1;
const WALLET_MAGIC: &str = "CHERAKS-WALLET-V1";

#[derive(Debug, PartialEq, Eq)]
pub enum WalletError {
    InvalidHex(String),
    InvalidPrivateKeyLength,
    Io(String),
    InvalidFormat,
    UnsupportedVersion(u32),
    DecryptionFailed,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(msg) => write!(f, "invalid hex: {msg}"),
            Self::InvalidPrivateKeyLength => write!(f, "private key must be exactly 32 bytes"),
            Self::Io(msg) => write!(f, "wallet I/O error: {msg}"),
            Self::InvalidFormat => write!(f, "invalid wallet file format"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wallet format version: {v}"),
            Self::DecryptionFailed => write!(f, "wallet decryption failed; check passphrase"),
        }
    }
}

impl std::error::Error for WalletError {}

#[derive(Serialize, Deserialize)]
struct EncryptedWalletFile {
    magic: String,
    version: u32,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
    mac_hex: String,
}

pub struct Wallet {
    signing_key: SigningKey,
}

impl Wallet {
    pub fn generate() -> Self {
        let secret_bytes: [u8; 32] = rand::random();
        Self {
            signing_key: SigningKey::from_bytes(&secret_bytes),
        }
    }

    pub fn from_private_key_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn from_private_key_hex(hex_str: &str) -> Result<Self, WalletError> {
        let trimmed = hex_str.trim();
        let bytes = decode_hex_32(trimmed)?;
        Ok(Self::from_private_key_bytes(&bytes))
    }

    pub fn private_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn private_key_hex(&self) -> String {
        encode_hex(&self.signing_key.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn address(&self) -> String {
        encode_hex(&self.public_key_bytes())
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<(), WalletError> {
        let salt: [u8; 16] = rand::random();
        let nonce: [u8; 16] = rand::random();
        let secret = self.signing_key.to_bytes();

        let (keystream, _) = derive_wallet_keys(passphrase, &salt, &nonce, &[0u8; 32]);
        let mut ciphertext = [0u8; 32];
        for i in 0..32 {
            ciphertext[i] = secret[i] ^ keystream[i];
        }
        let (_, mac) = derive_wallet_keys(passphrase, &salt, &nonce, &ciphertext);

        let payload = EncryptedWalletFile {
            magic: WALLET_MAGIC.to_string(),
            version: WALLET_FORMAT_VERSION,
            salt_hex: encode_hex(&salt),
            nonce_hex: encode_hex(&nonce),
            ciphertext_hex: encode_hex(&ciphertext),
            mac_hex: encode_hex(&mac),
        };

        let serialized =
            serde_json::to_string_pretty(&payload).map_err(|e| WalletError::Io(e.to_string()))?;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| WalletError::Io(e.to_string()))?;
            }
        }

        fs::write(path, serialized).map_err(|e| WalletError::Io(e.to_string()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }

        Ok(())
    }

    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self, WalletError> {
        let raw = fs::read_to_string(path).map_err(|e| WalletError::Io(e.to_string()))?;
        let parsed: EncryptedWalletFile =
            serde_json::from_str(&raw).map_err(|_| WalletError::InvalidFormat)?;

        if parsed.magic != WALLET_MAGIC {
            return Err(WalletError::InvalidFormat);
        }
        if parsed.version != WALLET_FORMAT_VERSION {
            return Err(WalletError::UnsupportedVersion(parsed.version));
        }

        let salt = decode_hex_16(&parsed.salt_hex)?;
        let nonce = decode_hex_16(&parsed.nonce_hex)?;
        let ciphertext = decode_hex_32(&parsed.ciphertext_hex)?;
        let expected_mac = decode_hex_32(&parsed.mac_hex)?;

        let (keystream, computed_mac) = derive_wallet_keys(passphrase, &salt, &nonce, &ciphertext);
        if !constant_time_eq(&computed_mac, &expected_mac) {
            return Err(WalletError::DecryptionFailed);
        }

        let mut secret = [0u8; 32];
        for i in 0..32 {
            secret[i] = ciphertext[i] ^ keystream[i];
        }

        let signing_key = SigningKey::from_bytes(&secret);
        let _ = VerifyingKey::from(&signing_key);
        Ok(Self { signing_key })
    }
}

fn derive_wallet_keys(
    passphrase: &str,
    salt: &[u8; 16],
    nonce: &[u8; 16],
    mac_target: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut enc_hasher = Sha256::new();
    enc_hasher.update(b"CHERAKS-WALLET-ENC-V1:");
    enc_hasher.update(salt);
    enc_hasher.update(nonce);
    enc_hasher.update(passphrase.as_bytes());
    let keystream: [u8; 32] = enc_hasher.finalize().into();

    let mut mac_hasher = Sha256::new();
    mac_hasher.update(b"CHERAKS-WALLET-MAC-V1:");
    mac_hasher.update(salt);
    mac_hasher.update(nonce);
    mac_hasher.update(passphrase.as_bytes());
    mac_hasher.update(mac_target);
    let mac: [u8; 32] = mac_hasher.finalize().into();

    (keystream, mac)
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_16(hex_str: &str) -> Result<[u8; 16], WalletError> {
    let bytes = decode_hex_vec(hex_str)?;
    if bytes.len() != 16 {
        return Err(WalletError::InvalidFormat);
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], WalletError> {
    let bytes = decode_hex_vec(hex_str)?;
    if bytes.len() != 32 {
        return Err(WalletError::InvalidPrivateKeyLength);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn decode_hex_vec(hex_str: &str) -> Result<Vec<u8>, WalletError> {
    if !hex_str.len().is_multiple_of(2) {
        return Err(WalletError::InvalidHex("odd hex length".to_string()));
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let raw = hex_str.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let hi = hex_nibble(raw[i])
            .ok_or_else(|| WalletError::InvalidHex("invalid hex char".to_string()))?;
        let lo = hex_nibble(raw[i + 1])
            .ok_or_else(|| WalletError::InvalidHex("invalid hex char".to_string()))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_wallet_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("cheraks_{name}_{nanos}.wallet.json"))
    }

    #[test]
    fn generates_valid_hex_address_and_imports_private_key() {
        let w1 = Wallet::generate();
        let addr = w1.address();
        assert_eq!(addr.len(), 64);

        let priv_hex = w1.private_key_hex();
        let w2 = Wallet::from_private_key_hex(&priv_hex).expect("valid hex key should import");
        assert_eq!(w1.address(), w2.address());
        assert_eq!(w1.public_key_bytes(), w2.public_key_bytes());
    }

    #[test]
    fn encrypted_wallet_save_and_load_rejects_wrong_passphrase() {
        let wallet = Wallet::generate();
        let path = temp_wallet_path("enc_test");

        wallet
            .save_encrypted(&path, "correct-passphrase")
            .expect("wallet should save encrypted");

        let loaded = Wallet::load_encrypted(&path, "correct-passphrase")
            .expect("wallet should decrypt with right passphrase");
        assert_eq!(loaded.address(), wallet.address());
        assert_eq!(loaded.private_key_bytes(), wallet.private_key_bytes());

        let wrong = Wallet::load_encrypted(&path, "wrong-passphrase");
        assert_eq!(wrong.err(), Some(WalletError::DecryptionFailed));

        let _ = fs::remove_file(&path);
    }
}
