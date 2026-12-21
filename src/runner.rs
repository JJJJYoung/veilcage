use crate::events::{EventBus, EventKind, EventSeverity, KillSignal};
use crate::proxy::RunningProxy;
use crate::shadow::ShadowRegistry;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// Result of running a sandboxed command inside VeilCage.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub exit_code: Option<i32>,
    pub killed_by_veilcage: bool,
    pub kill_reason: Option<String>,
    pub captured_output: Vec<String>,
}

/// Options for executing a child process under VeilCage protection.
pub struct RunOptions {
    pub program: String,
    pub args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    /// When `true`, stdout/stderr lines are captured into `output_sink` (used by TUI / tests).
    /// When `false`, child inherits stdout/stderr directly.
    pub capture_output: bool,
    pub output_sink: Option<Arc<Mutex<Vec<String>>>>,
}

#[cfg(windows)]
mod os_kill {
    use std::os::windows::io::RawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    /// RAII wrapper around a Win32 Job Object that guarantees atomic termination of the entire
    /// child process tree (child + every grandchild subprocess).
    pub struct ProcessTreeGuard {
        job: HANDLE,
    }

    // SAFETY: Win32 Job Object handles are kernel handles safe to send across threads.
    unsafe impl Send for ProcessTreeGuard {}
    unsafe impl Sync for ProcessTreeGuard {}

    impl ProcessTreeGuard {
        pub fn new() -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self { job })
            }
        }

        pub fn assign(&self, raw_process_handle: RawHandle) -> bool {
            unsafe { AssignProcessToJobObject(self.job, raw_process_handle as HANDLE) != 0 }
        }

        pub fn kill_tree(&self) {
            unsafe {
                let _ = TerminateJobObject(self.job, 137);
            }
        }
    }

    impl Drop for ProcessTreeGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.job.is_null() {
                    CloseHandle(self.job);
                }
            }
        }
    }
}

#[cfg(unix)]
mod os_kill {
    pub struct ProcessTreeGuard {
        pgid: i32,
    }

    impl ProcessTreeGuard {
        pub fn from_pid(pid: u32) -> Self {
            Self { pgid: pid as i32 }
        }

        pub fn kill_tree(&self) {
            unsafe {
                let _ = libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }
}

/// Spawn and supervise a child process inside VeilCage:
/// - Writes the ephemeral session CA public cert to a temporary `.pem` file
/// - Strips real secret variables from the child's environment
/// - Injects format-preserving shadow tokens + proxy env vars + CA trust env vars
/// - Listens for `KillSignal` and atomically terminates the entire process tree on exfiltration
pub async fn run_sandboxed(
    registry: &ShadowRegistry,
    proxy: &RunningProxy,
    events: &EventBus,
    opts: RunOptions,
) -> Result<RunOutcome> {
    let temp_dir = tempfile::tempdir().context("failed to create ephemeral CA temp dir")?;
    let ca_pem_path: PathBuf = temp_dir.path().join("veilcage-session-ca.pem");
    proxy.ca.write_public_pem(&ca_pem_path)?;

    let ca_str = ca_pem_path.to_string_lossy().to_string();
    let proxy_url = proxy.proxy_url();

    let mut cmd = Command::new(&opts.program);
    cmd.args(&opts.args);

    // Strip any real secrets or pre-existing proxy vars from inherited environment
    let secret_names: HashSet<&str> = registry.entries().iter().map(|e| e.name.as_str()).collect();
    for key in &secret_names {
        cmd.env_remove(key);
    }

    // Inject shadow tokens
    for (k, shadow_val) in registry.child_env_pairs() {
        cmd.env(k, shadow_val);
    }

    // Inject proxy routing and CA trust variables recognized across major ecosystems
    // (Node.js, Python/requests/httpx, curl, Rust/cargo, Go, Git, AWS CLI, OpenSSL, Deno)
    for proxy_var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env(proxy_var, &proxy_url);
    }
    for ca_var in [
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "DENO_CERT",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
    ] {
        cmd.env(ca_var, &ca_str);
    }

    // Ensure localhost/demo override hosts STILL traverse VeilCage proxy
    cmd.env("NO_PROXY", "");
    cmd.env("no_proxy", "");
    cmd.env("VEILCAGE_ACTIVE", "1");

    for (k, v) in &opts.extra_env {
        cmd.env(k, v);
    }

    if opts.capture_output {
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::inherit());
        cmd.stderr(Stdio::inherit());
        cmd.stdin(Stdio::inherit());
    }

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    let cmd_display = if opts.args.is_empty() {
        opts.program.clone()
    } else {
        format!("{} {}", opts.program, opts.args.join(" "))
    };
    events.emit(
        EventSeverity::Info,
        EventKind::SessionStarted {
            command: cmd_display,
            proxy_addr: proxy_url.clone(),
            secret_count: registry.len(),
        },
    );

    let mut kill_rx = events.subscribe_kill();

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn sandboxed command `{}`", opts.program))?;

    #[cfg(windows)]
    let tree_guard = {
        let g = os_kill::ProcessTreeGuard::new();
        if let (Some(ref guard), Some(raw_handle)) = (&g, child.raw_handle()) {
            guard.assign(raw_handle);
        }
        g
    };

    #[cfg(unix)]
    let tree_guard = child.id().map(os_kill::ProcessTreeGuard::from_pid);

    let sink = opts
        .output_sink
        .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));

    let mut reader_handles = Vec::new();
    if opts.capture_output {
        if let Some(stdout) = child.stdout.take() {
            let s = Arc::clone(&sink);
            reader_handles.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Ok(mut guard) = s.lock() {
                        if guard.len() >= 500 {
                            guard.remove(0);
                        }
                        guard.push(line);
                    }
                }
            }));
        }
        if let Some(stderr) = child.stderr.take() {
            let s = Arc::clone(&sink);
            reader_handles.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Ok(mut guard) = s.lock() {
                        if guard.len() >= 500 {
                            guard.remove(0);
                        }
                        guard.push(format!("[stderr] {line}"));
                    }
                }
            }));
        }
    }

    let mut killed_by_veilcage = false;
    let mut kill_reason: Option<String> = None;
    let exit_code: Option<i32>;

    tokio::select! {
        status_res = child.wait() => {
            exit_code = status_res.ok().and_then(|s| s.code());
        }
        Ok(KillSignal { reason, .. }) = kill_rx.recv() => {
            killed_by_veilcage = true;
            kill_reason = Some(reason);
            // Atomically kill entire child process tree
            if let Some(ref guard) = tree_guard {
                guard.kill_tree();
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            exit_code = Some(137);
        }
    }

    // Drain any buffered output lines briefly
    for handle in reader_handles {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), handle).await;
    }

    events.emit(
        if killed_by_veilcage {
            EventSeverity::Kill
        } else {
            EventSeverity::Info
        },
        EventKind::ChildExited {
            exit_code,
            killed_by_veilcage,
        },
    );

    let captured_output = sink.lock().map(|g| g.clone()).unwrap_or_default();

    // Keep `temp_dir` alive until after child exits so CA PEM remains valid throughout run
    drop(temp_dir);

    Ok(RunOutcome {
        exit_code,
        killed_by_veilcage,
        kill_reason,
        captured_output,
    })
}
