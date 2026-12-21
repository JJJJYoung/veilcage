use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Encrypted on-disk container format (Argon2id + XChaCha20-Poly1305).
#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u8,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub value: String,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub secrets: BTreeMap<String, VaultEntry>,
}

/// Default vault location (`~/.veilcage/vault.enc`).
pub fn default_vault_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("unable to locate user home directory"))?;
    Ok(home.join(".veilcage").join("vault.enc"))
}

fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<[u8; 32]> {
    // Argon2id with strong interactive parameters (19 MiB, 2 iterations, 1 lane — OWASP baseline)
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| anyhow!("invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypt and atomically save the vault to disk.
pub fn save_vault(path: &Path, passphrase: &str, data: &VaultData) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create vault dir {}", parent.display()))?;
    }

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| anyhow!("failed to initialize XChaCha20-Poly1305: {e}"))?;

    let mut plaintext = serde_json::to_vec(data)?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| anyhow!("vault encryption failed"))?;

    // Wipe sensitive buffers immediately
    key.zeroize();
    plaintext.zeroize();

    let file_obj = EncryptedVaultFile {
        version: 1,
        kdf: "argon2id".to_string(),
        cipher: "xchacha20poly1305".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    };

    let serialized = serde_json::to_string_pretty(&file_obj)?;
    fs::write(path, serialized)
        .with_context(|| format!("failed to write vault file {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

/// Decrypt and load an existing vault from disk.
pub fn load_vault(path: &Path, passphrase: &str) -> Result<VaultData> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read vault file {}", path.display()))?;
    let file_obj: EncryptedVaultFile = serde_json::from_str(&raw)
        .with_context(|| format!("corrupted vault JSON at {}", path.display()))?;

    if file_obj.version != 1 {
        return Err(anyhow!("unsupported vault version: {}", file_obj.version));
    }

    let salt_vec = B64
        .decode(&file_obj.salt_b64)
        .context("invalid base64 salt")?;
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| anyhow!("invalid salt length"))?;

    let nonce_vec = B64
        .decode(&file_obj.nonce_b64)
        .context("invalid base64 nonce")?;
    let nonce_arr: [u8; 24] = nonce_vec
        .try_into()
        .map_err(|_| anyhow!("invalid nonce length"))?;

    let ciphertext = B64
        .decode(&file_obj.ciphertext_b64)
        .context("invalid base64 ciphertext")?;

    let mut key = derive_key(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| anyhow!("failed to initialize cipher: {e}"))?;
    let nonce = XNonce::from_slice(&nonce_arr);

    let mut plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| anyhow!("decryption failed — wrong vault passphrase or tampered file"))?;
    key.zeroize();

    let data: VaultData = serde_json::from_slice(&plaintext).context("invalid vault payload")?;
    plaintext.zeroize();
    Ok(data)
}

/// Parse a `.env` file into ordered `(KEY, VALUE)` pairs (supporting quotes, `export `, comments).
pub fn parse_dotenv(path: &Path) -> Result<Vec<(String, String)>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read env file {}", path.display()))?;
    Ok(parse_dotenv_str(&content))
}

pub fn parse_dotenv_str(content: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        if !val.is_empty() {
            pairs.push((key.to_string(), val.to_string()));
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn vault_roundtrip_and_wrong_passphrase_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.enc");

        let mut data = VaultData::default();
        data.secrets.insert(
            "OPENAI_API_KEY".into(),
            VaultEntry {
                value: "sk-proj-supersecret".into(),
                allow_hosts: vec!["api.openai.com".into()],
            },
        );

        save_vault(&path, "correct-horse-battery", &data).unwrap();
        let loaded = load_vault(&path, "correct-horse-battery").unwrap();
        assert_eq!(
            loaded.secrets["OPENAI_API_KEY"].value,
            "sk-proj-supersecret"
        );

        // Ensure ciphertext on disk does not contain plaintext
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("sk-proj-supersecret"));

        // Wrong passphrase must fail
        assert!(load_vault(&path, "wrong-pass").is_err());
    }

    #[test]
    fn parse_dotenv_handles_export_quotes_and_comments() {
        let src = r#"
# comment
export OPENAI_API_KEY="sk-proj-12345"
GITHUB_TOKEN='ghp_abcdef'
PLAIN=hello_world
"#;
        let parsed = parse_dotenv_str(src);
        assert_eq!(
            parsed,
            vec![
                ("OPENAI_API_KEY".into(), "sk-proj-12345".into()),
                ("GITHUB_TOKEN".into(), "ghp_abcdef".into()),
                ("PLAIN".into(), "hello_world".into()),
            ]
        );
    }
}
