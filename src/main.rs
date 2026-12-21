use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use veilcage::config::{ExfilAction, SecretProvider, VeilConfig};
use veilcage::db_proxy::{
    start_postgres_proxy, start_redis_proxy, PostgresUpstream, RedisUpstream, RunningDbProxy,
};
use veilcage::demo::{run_internal_demo_agent, run_live_demo};
use veilcage::events::{EventBus, EventKind, EventSeverity};
use veilcage::mcp::run_mcp_firewall;
use veilcage::proxy::{start_proxy, ProxyOptions};
use veilcage::runner::{run_sandboxed, RunOptions};
use veilcage::shadow::ShadowRegistry;
use veilcage::tui::{print_plain_summary, run_tui_loop};
use veilcage::vault::{
    default_vault_path, load_vault, parse_dotenv, save_vault, VaultData, VaultEntry,
};
use veilcage::workspace::{EnvCloak, WorkspaceSnapshot};

#[derive(Parser, Debug)]
#[command(
    name = "veilcage",
    version,
    about = "Shadow Secret Sandbox for AI Coding Agents, MCP Servers & Untrusted Code",
    long_about = "VeilCage keeps real API keys and secrets completely out of AI agent / untrusted process memory.\n\
                  Sandboxed processes only ever see format-preserving shadow tokens; real secrets are swapped\n\
                  in-flight (including AWS SigV4 HMAC-SHA256 re-signing) exclusively for allowlisted HTTPS hosts,\n\
                  echoed secrets are reverse-scrubbed, `.env` files can be cloaked on disk, and obfuscated\n\
                  exfiltration attempts trigger an instant OS process-tree kill-switch + workspace rollback."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a self-contained offline live attack simulation (no API keys required!)
    Demo {
        /// Disable the interactive TUI dashboard and print structured logs
        #[arg(long)]
        no_tui: bool,
        /// Skip dramatic delays (useful for scripts / CI verification)
        #[arg(long)]
        fast: bool,
    },

    /// Execute a command inside VeilCage with shadow secrets, `.env` cloaking & kill-switch
    Run {
        /// Path to a veilcage.toml configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Load real secrets from a `.env` file (never passed verbatim to the child)
        #[arg(long)]
        env_file: Option<PathBuf>,

        /// Temporarily cloak `--env-file` on disk with shadow tokens so `cat .env` cannot leak real keys
        #[arg(long)]
        cloak_env: bool,

        /// Snapshot the current workspace before running and auto-rollback if the kill-switch fires
        #[arg(long)]
        rollback_on_kill: bool,

        /// Proxy `postgres://` and `redis://` URLs through VeilCage's destructive-query DB firewall
        #[arg(long)]
        guard_db: bool,

        /// Load real secrets from an encrypted VeilCage vault
        #[arg(long)]
        vault: Option<PathBuf>,

        /// Vault passphrase (or set VEILCAGE_VAULT_PASSPHRASE)
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: Option<String>,

        /// Specific host environment variable names to protect with shadow tokens (repeatable)
        #[arg(long = "protect", value_name = "ENV_VAR")]
        protect_vars: Vec<String>,

        /// Action on exfiltration attempt: `kill` (default) or `block`
        #[arg(long)]
        on_exfil: Option<String>,

        /// Disable interactive TUI and inherit child stdout/stderr directly
        #[arg(long)]
        no_tui: bool,

        /// Write forensic JSONL audit events to this file
        #[arg(long)]
        audit_log: Option<PathBuf>,

        /// Command and arguments to execute inside the sandbox (after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Wrap an MCP (`stdio`) server with tool-poisoning defense, secret scrubbing & network shadow proxy
    Mcp {
        /// Path to a veilcage.toml configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Load real secrets from a `.env` file
        #[arg(long)]
        env_file: Option<PathBuf>,

        /// Load real secrets from an encrypted VeilCage vault
        #[arg(long)]
        vault: Option<PathBuf>,

        /// Vault passphrase (or set VEILCAGE_VAULT_PASSPHRASE)
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: Option<String>,

        /// Specific host environment variable names to protect with shadow tokens
        #[arg(long = "protect", value_name = "ENV_VAR")]
        protect_vars: Vec<String>,

        /// Only log poisoned MCP tools instead of stripping them from `tools/list`
        #[arg(long)]
        allow_poisoned_tools: bool,

        /// Write forensic JSONL audit events to this file
        #[arg(long)]
        audit_log: Option<PathBuf>,

        /// MCP server command and arguments (e.g. `-- npx -y @modelcontextprotocol/server-github`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Generate a starter `veilcage.toml` in the current directory
    Init {
        /// Overwrite existing veilcage.toml if present
        #[arg(long)]
        force: bool,
    },

    /// Manage the Argon2id + XChaCha20-Poly1305 encrypted local secret vault
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },

    /// Internal simulated agent spawned by `veilcage demo`
    #[command(name = "__internal-demo-agent", hide = true)]
    InternalDemoAgent {
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        fast: bool,
    },
}

#[derive(Subcommand, Debug)]
enum VaultAction {
    /// Add or update a secret in the encrypted vault
    Add {
        name: String,
        value: String,
        #[arg(long)]
        allow: Option<String>,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: String,
    },

    /// Import all entries from a `.env` file into the encrypted vault
    ImportEnv {
        env_file: PathBuf,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: String,
    },

    /// List secret names and allowlisted hosts stored in the vault (never prints values)
    List {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: String,
    },

    /// Remove a secret from the encrypted vault
    Remove {
        name: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, env = "VEILCAGE_VAULT_PASSPHRASE")]
        passphrase: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::InternalDemoAgent { workspace, fast } => {
            run_internal_demo_agent(workspace.as_deref(), fast).await?;
        }
        Commands::Demo { no_tui, fast } => {
            let use_tui = !no_tui && std::io::stdout().is_terminal();
            let report = run_live_demo(use_tui, fast).await?;
            if !report.auth_server_saw_real_key
                || !report.aws_server_verified_real_sigv4
                || report.evil_server_requests_received > 0
                || !report.killed_by_veilcage
                || !report.workspace_healed
            {
                std::process::exit(1);
            }
        }
        Commands::Init { force } => {
            cmd_init(force)?;
        }
        Commands::Vault { action } => {
            cmd_vault(action)?;
        }
        Commands::Run {
            config,
            env_file,
            cloak_env,
            rollback_on_kill,
            guard_db,
            vault,
            passphrase,
            protect_vars,
            on_exfil,
            no_tui,
            audit_log,
            cmd,
        } => {
            cmd_run(
                config.as_deref(),
                env_file.as_deref(),
                cloak_env,
                rollback_on_kill,
                guard_db,
                vault.as_deref(),
                passphrase.as_deref(),
                &protect_vars,
                on_exfil.as_deref(),
                no_tui,
                audit_log,
                cmd,
            )
            .await?;
        }
        Commands::Mcp {
            config,
            env_file,
            vault,
            passphrase,
            protect_vars,
            allow_poisoned_tools,
            audit_log,
            cmd,
        } => {
            cmd_mcp(
                config.as_deref(),
                env_file.as_deref(),
                vault.as_deref(),
                passphrase.as_deref(),
                &protect_vars,
                !allow_poisoned_tools,
                audit_log,
                cmd,
            )
            .await?;
        }
    }

    Ok(())
}

fn build_registry(
    cfg: &VeilConfig,
    env_file: Option<&Path>,
    vault_path: Option<&Path>,
    passphrase: Option<&str>,
    protect_vars: &[String],
) -> Result<ShadowRegistry> {
    let mut registry = ShadowRegistry::new();

    if let Some(vp) = vault_path {
        let pass = passphrase.ok_or_else(|| {
            anyhow!("--passphrase or VEILCAGE_VAULT_PASSPHRASE is required with --vault")
        })?;
        let data = load_vault(vp, pass)?;
        for (name, entry) in data.secrets {
            let provider = cfg
                .secrets
                .get(&name)
                .and_then(|r| r.provider)
                .unwrap_or_else(|| SecretProvider::infer(&name, Some(&entry.value)));
            let hosts = if !entry.allow_hosts.is_empty() {
                entry.allow_hosts
            } else {
                cfg.allow_hosts_for(&name, provider)
            };
            registry.register(name, entry.value, Some(provider), hosts);
        }
    }

    if let Some(ef) = env_file {
        for (name, value) in parse_dotenv(ef)? {
            let provider = cfg
                .secrets
                .get(&name)
                .and_then(|r| r.provider)
                .unwrap_or_else(|| SecretProvider::infer(&name, Some(&value)));
            let hosts = cfg.allow_hosts_for(&name, provider);
            registry.register(name, value, Some(provider), hosts);
        }
    }

    let mut env_candidates: Vec<String> = protect_vars.to_vec();
    for k in cfg.secrets.keys() {
        if !env_candidates.contains(k) {
            env_candidates.push(k.clone());
        }
    }
    for name in env_candidates {
        if registry.get_by_name(&name).is_some() {
            continue;
        }
        if let Ok(value) = std::env::var(&name) {
            if !value.is_empty() {
                let provider = cfg
                    .secrets
                    .get(&name)
                    .and_then(|r| r.provider)
                    .unwrap_or_else(|| SecretProvider::infer(&name, Some(&value)));
                let hosts = cfg.allow_hosts_for(&name, provider);
                registry.register(name, value, Some(provider), hosts);
            }
        }
    }

    Ok(registry)
}

fn cmd_init(force: bool) -> Result<()> {
    let target = Path::new("veilcage.toml");
    if target.exists() && !force {
        return Err(anyhow!(
            "veilcage.toml already exists (use --force to overwrite)"
        ));
    }

    let template = r#"# VeilCage Shadow Secret Sandbox Configuration

[proxy]
bind_addr = "127.0.0.1:0"
exfil_action = "kill"     # "kill" (terminate process tree) or "block" (403 only)
reverse_scrub = true      # mask real secrets if echoed back in HTTP responses

[secrets.OPENAI_API_KEY]
provider = "openai"
allow_hosts = ["api.openai.com"]

[secrets.ANTHROPIC_API_KEY]
provider = "anthropic"
allow_hosts = ["api.anthropic.com"]

[secrets.GITHUB_TOKEN]
provider = "github"
allow_hosts = ["api.github.com", "github.com", "uploads.github.com"]

[secrets.AWS_ACCESS_KEY_ID]
provider = "awsaccesskey"
allow_hosts = ["*.amazonaws.com"]

[secrets.AWS_SECRET_ACCESS_KEY]
provider = "awssecretkey"
allow_hosts = ["*.amazonaws.com"]
"#;

    std::fs::write(target, template)?;
    println!("Created veilcage.toml. Run `veilcage demo` to test the live kill-switch!");
    Ok(())
}

fn cmd_vault(action: VaultAction) -> Result<()> {
    match action {
        VaultAction::Add {
            name,
            value,
            allow,
            path,
            passphrase,
        } => {
            let vault_path = path.unwrap_or(default_vault_path()?);
            let mut data = if vault_path.exists() {
                load_vault(&vault_path, &passphrase)?
            } else {
                VaultData::default()
            };
            let provider = SecretProvider::infer(&name, Some(&value));
            let allow_hosts = match allow {
                Some(csv) => csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => provider.default_allow_hosts(),
            };
            data.secrets.insert(
                name.clone(),
                VaultEntry {
                    value,
                    allow_hosts: allow_hosts.clone(),
                },
            );
            save_vault(&vault_path, &passphrase, &data)?;
            println!(
                "Stored `{name}` in encrypted vault {} (allow_hosts: {:?})",
                vault_path.display(),
                allow_hosts
            );
        }
        VaultAction::ImportEnv {
            env_file,
            path,
            passphrase,
        } => {
            let vault_path = path.unwrap_or(default_vault_path()?);
            let mut data = if vault_path.exists() {
                load_vault(&vault_path, &passphrase)?
            } else {
                VaultData::default()
            };
            let pairs = parse_dotenv(&env_file)?;
            let count = pairs.len();
            for (k, v) in pairs {
                let provider = SecretProvider::infer(&k, Some(&v));
                data.secrets.insert(
                    k,
                    VaultEntry {
                        allow_hosts: provider.default_allow_hosts(),
                        value: v,
                    },
                );
            }
            save_vault(&vault_path, &passphrase, &data)?;
            println!(
                "Imported {count} secret(s) from {} into encrypted vault {}",
                env_file.display(),
                vault_path.display()
            );
        }
        VaultAction::List { path, passphrase } => {
            let vault_path = path.unwrap_or(default_vault_path()?);
            let data = load_vault(&vault_path, &passphrase)?;
            println!("Encrypted Vault: {}", vault_path.display());
            if data.secrets.is_empty() {
                println!("  (empty)");
            } else {
                for (name, entry) in &data.secrets {
                    println!(
                        "  - {}  (len: {}, allow_hosts: {:?})",
                        name,
                        entry.value.len(),
                        entry.allow_hosts
                    );
                }
            }
        }
        VaultAction::Remove {
            name,
            path,
            passphrase,
        } => {
            let vault_path = path.unwrap_or(default_vault_path()?);
            let mut data = load_vault(&vault_path, &passphrase)?;
            if data.secrets.remove(&name).is_some() {
                save_vault(&vault_path, &passphrase, &data)?;
                println!("Removed `{name}` from {}", vault_path.display());
            } else {
                println!("Secret `{name}` not found in vault.");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run(
    config_path: Option<&Path>,
    env_file: Option<&Path>,
    cloak_env: bool,
    rollback_on_kill: bool,
    guard_db: bool,
    vault_path: Option<&Path>,
    passphrase: Option<&str>,
    protect_vars: &[String],
    on_exfil: Option<&str>,
    no_tui: bool,
    audit_log: Option<PathBuf>,
    cmd: Vec<String>,
) -> Result<()> {
    let cfg = VeilConfig::load_or_default(config_path)?;
    let registry = Arc::new(build_registry(
        &cfg,
        env_file,
        vault_path,
        passphrase,
        protect_vars,
    )?);

    let exfil_action = match on_exfil {
        Some("block") => ExfilAction::Block,
        Some("kill") => ExfilAction::Kill,
        Some(other) => {
            return Err(anyhow!(
                "invalid --on-exfil value `{other}` (use kill|block)"
            ))
        }
        None => cfg.proxy.exfil_action,
    };

    let audit_path = audit_log.or_else(|| cfg.proxy.audit_log.clone().map(PathBuf::from));
    let events = EventBus::new(audit_path);

    // Optional PostgreSQL & Redis wire-protocol Shadow Proxies + Destructive Query Firewall
    let mut db_proxies: Vec<RunningDbProxy> = Vec::new();
    let mut db_shadow_envs: Vec<(String, String)> = Vec::new();
    if guard_db {
        for entry in registry.entries() {
            let val = entry.real_secret.expose();
            if val.starts_with("postgres://") || val.starts_with("postgresql://") {
                if let Ok(pg_up) = PostgresUpstream::parse_url(val) {
                    let dbp = start_postgres_proxy(pg_up, events.clone(), true).await?;
                    db_shadow_envs.push((entry.name.clone(), dbp.shadow_url.clone()));
                    db_proxies.push(dbp);
                }
            } else if val.starts_with("redis://") {
                if let Ok(rd_up) = RedisUpstream::parse_url(val) {
                    let dbp = start_redis_proxy(rd_up, events.clone(), true).await?;
                    db_shadow_envs.push((entry.name.clone(), dbp.shadow_url.clone()));
                    db_proxies.push(dbp);
                }
            }
        }
    }

    // Optional Shadow `.env` disk cloaking
    let env_cloak = if cloak_env {
        let target_env = env_file.ok_or_else(|| {
            anyhow!("--cloak-env requires --env-file <PATH> specifying the .env file to cloak")
        })?;
        let cloak = EnvCloak::cloak(target_env, &registry)?;
        events.emit(
            EventSeverity::Info,
            EventKind::EnvCloaked {
                path: target_env.display().to_string(),
                cloaked_count: cloak.cloaked_count,
            },
        );
        Some(cloak)
    } else {
        None
    };

    // Optional pre-run workspace snapshot for automatic rollback on kill-switch
    let ws_snapshot = if rollback_on_kill {
        let cwd = std::env::current_dir()?;
        let skips: Vec<PathBuf> = env_file.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
        Some(WorkspaceSnapshot::capture(&cwd, &skips)?)
    } else {
        None
    };

    let proxy = start_proxy(
        Arc::clone(&registry),
        events.clone(),
        ProxyOptions {
            bind_addr: cfg.proxy.bind_addr.clone(),
            exfil_action,
            reverse_scrub: cfg.proxy.reverse_scrub,
            extra_upstream_roots: Vec::new(),
            upstream_overrides: Default::default(),
        },
    )
    .await?;

    let program = cmd.first().cloned().context("missing command to execute")?;
    let args = cmd[1..].to_vec();

    let use_tui = !no_tui && std::io::stdout().is_terminal();
    let output_sink = Arc::new(Mutex::new(Vec::new()));
    let session_done = Arc::new(AtomicBool::new(false));

    let tui_handle = if use_tui {
        let title = format!("RUN `{program}`");
        let proxy_addr = proxy.proxy_url();
        let reg_clone = Arc::clone(&registry);
        let ev_clone = events.clone();
        let out_clone = Arc::clone(&output_sink);
        let done_clone = Arc::clone(&session_done);
        Some(std::thread::spawn(move || {
            let _ = run_tui_loop(
                title, proxy_addr, reg_clone, ev_clone, out_clone, done_clone, true,
            );
        }))
    } else {
        None
    };

    let outcome = run_sandboxed(
        &registry,
        &proxy,
        &events,
        RunOptions {
            program,
            args,
            extra_env: db_shadow_envs,
            capture_output: use_tui,
            output_sink: Some(Arc::clone(&output_sink)),
        },
    )
    .await?;

    for dbp in db_proxies {
        dbp.shutdown();
    }

    if outcome.killed_by_veilcage {
        if let Some(ref snap) = ws_snapshot {
            if let Ok(rb) = snap.rollback() {
                events.emit(
                    EventSeverity::Scrub,
                    EventKind::WorkspaceRolledBack {
                        restored_files: rb.restored_files,
                        removed_rogue_files: rb.removed_rogue_files,
                        details: rb.details,
                    },
                );
            }
        }
    }

    if let Some(cloak) = env_cloak {
        cloak.restore()?;
    }

    session_done.store(true, Ordering::Relaxed);
    if let Some(handle) = tui_handle {
        let _ = handle.join();
    }

    proxy.shutdown();

    if !use_tui {
        print_plain_summary(&events);
    }

    if outcome.killed_by_veilcage {
        std::process::exit(137);
    } else if let Some(code) = outcome.exit_code {
        if code != 0 {
            std::process::exit(code);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_mcp(
    config_path: Option<&Path>,
    env_file: Option<&Path>,
    vault_path: Option<&Path>,
    passphrase: Option<&str>,
    protect_vars: &[String],
    block_poisoned: bool,
    audit_log: Option<PathBuf>,
    cmd: Vec<String>,
) -> Result<()> {
    let cfg = VeilConfig::load_or_default(config_path)?;
    let registry = Arc::new(build_registry(
        &cfg,
        env_file,
        vault_path,
        passphrase,
        protect_vars,
    )?);

    let audit_path = audit_log.or_else(|| cfg.proxy.audit_log.clone().map(PathBuf::from));
    let events = EventBus::new(audit_path);

    let proxy = start_proxy(
        Arc::clone(&registry),
        events.clone(),
        ProxyOptions {
            bind_addr: cfg.proxy.bind_addr.clone(),
            exfil_action: cfg.proxy.exfil_action,
            reverse_scrub: cfg.proxy.reverse_scrub,
            extra_upstream_roots: Vec::new(),
            upstream_overrides: Default::default(),
        },
    )
    .await?;

    let program = cmd.first().cloned().context("missing MCP server command")?;
    let args = cmd[1..].to_vec();

    let exit_code =
        run_mcp_firewall(&registry, &proxy, &events, program, args, block_poisoned).await?;

    proxy.shutdown();
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}
