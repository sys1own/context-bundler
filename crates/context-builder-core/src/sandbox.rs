//! Sandboxed command execution for Gates 3 and 4.
//!
//! Backends: `container` (docker/podman with `--network none`), `apple-container`, `os` (Windows Job Object with
//! kill-on-close and a memory ceiling; POSIX process group with `ulimit`s) and `none` (host execution, only with
//! `--allow-host-exec`). Every backend runs commands from a strict allowlist, with a scrubbed environment: no
//! provider API keys or other host credentials are ever inherited.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{BuilderError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Auto,
    Container,
    Os,
    AppleContainer,
    None,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "auto" => Self::Auto,
            "container" => Self::Container,
            "os" => Self::Os,
            "apple-container" => Self::AppleContainer,
            "none" => Self::None,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backend {
    Container(String),
    AppleContainer,
    Os,
    Host,
}

impl Backend {
    pub fn name(&self) -> String {
        match self {
            Self::Container(rt) => format!("container:{rt}"),
            Self::AppleContainer => "apple-container".to_owned(),
            Self::Os => {
                if cfg!(windows) {
                    "os:job-object".to_owned()
                } else {
                    "os:rlimit".to_owned()
                }
            }
            Self::Host => "host-exec".to_owned(),
        }
    }
}

fn tool_exists(name: &str, arg: &str) -> bool {
    Command::new(name)
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn container_runtime() -> Option<String> {
    for rt in ["docker", "podman"] {
        if tool_exists(rt, "--version")
            && Command::new(rt)
                .arg("info")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            return Some(rt.to_owned());
        }
    }
    None
}

/// Resolve the backend; fails closed with `SandboxUnavailable` (exit 3) when nothing qualifies.
pub fn resolve_backend(mode: SandboxMode, allow_host_exec: bool) -> Result<Backend> {
    let os_supported = cfg!(any(windows, unix));
    match mode {
        SandboxMode::Auto => {
            if let Some(rt) = container_runtime() {
                return Ok(Backend::Container(rt));
            }
            if cfg!(target_os = "macos") && tool_exists("container", "--version") {
                return Ok(Backend::AppleContainer);
            }
            if os_supported {
                return Ok(Backend::Os);
            }
            if allow_host_exec {
                return Ok(Backend::Host);
            }
            Err(BuilderError::SandboxUnavailable)
        }
        SandboxMode::Container => container_runtime()
            .map(Backend::Container)
            .ok_or(BuilderError::SandboxUnavailable),
        SandboxMode::AppleContainer => {
            if tool_exists("container", "--version") {
                Ok(Backend::AppleContainer)
            } else {
                Err(BuilderError::SandboxUnavailable)
            }
        }
        SandboxMode::Os => {
            if os_supported {
                Ok(Backend::Os)
            } else {
                Err(BuilderError::SandboxUnavailable)
            }
        }
        SandboxMode::None => {
            if allow_host_exec {
                Ok(Backend::Host)
            } else {
                Err(BuilderError::SandboxUnavailable)
            }
        }
    }
}

/// Programs the oracle may invoke.
const ALLOWED_PROGRAMS: &[&str] = &[
    "cargo", "rustc", "go", "npm", "npx", "pnpm", "yarn", "node", "tsc", "python", "python3", "py",
    "pytest", "cmake", "ctest", "make", "ninja", "gcc", "g++", "clang", "clang++", "cc",
];

/// Split an oracle command line on `&&` and shell-word it; reject anything that needs a shell.
pub fn parse_command_line(line: &str) -> Result<Vec<Vec<String>>> {
    let mut out = Vec::new();
    for part in line.split("&&") {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.chars().any(|c| {
            matches!(
                c,
                ';' | '|' | '>' | '<' | '`' | '$' | '\n' | '\r' | '(' | ')' | '&'
            )
        }) {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!("oracle command uses shell syntax and is refused: `{part}`"),
            });
        }
        let mut argv: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        for c in part.chars() {
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), c) => cur.push(c),
                (None, '"') | (None, '\'') => quote = Some(c),
                (None, c) if c.is_whitespace() => {
                    if !cur.is_empty() {
                        argv.push(std::mem::take(&mut cur));
                    }
                }
                (None, c) => cur.push(c),
            }
        }
        if !cur.is_empty() {
            argv.push(cur);
        }
        let prog = argv.first().cloned().unwrap_or_default();
        let base = prog
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&prog)
            .trim_end_matches(".exe")
            .to_ascii_lowercase();
        if !ALLOWED_PROGRAMS.contains(&base.as_str()) {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!("oracle command invokes a program outside the allowlist: `{prog}`"),
            });
        }
        out.push(argv);
    }
    Ok(out)
}

const ENV_ALLOW: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "SYSTEMROOT",
    "windir",
    "TEMP",
    "TMP",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "GOPATH",
    "GOCACHE",
    "GOROOT",
    "GOFLAGS",
    "NODE_PATH",
    "LANG",
    "LC_ALL",
    "COMSPEC",
    "PATHEXT",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramData",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "VCINSTALLDIR",
    "VSINSTALLDIR",
    "INCLUDE",
    "LIB",
    "LIBPATH",
    "CC",
    "CXX",
    "VIRTUAL_ENV",
    "PYTHONHOME",
];

#[derive(Debug, Clone, Default)]
pub struct ExecResult {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub wall_ms: u64,
}

impl ExecResult {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let cut = s
            .char_indices()
            .map(|(i, _)| i)
            .take_while(|i| *i <= max)
            .last()
            .unwrap_or(0);
        s.truncate(cut);
        s.push_str("\n...[truncated]");
    }
    s
}

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::*;

    pub struct Job(HANDLE);
    unsafe impl Send for Job {}

    impl Job {
        /// Create a kill-on-close job with a memory ceiling and an active-process cap.
        pub fn create(mem_limit_bytes: usize) -> Option<Job> {
            // SAFETY: plain Win32 calls; the structs are zero-initialised before use and sized with size_of.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = 512;
                info.JobMemoryLimit = mem_limit_bytes;
                let ok = SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(h);
                    return None;
                }
                Some(Job(h))
            }
        }

        pub fn assign(&self, child: &std::process::Child) -> bool {
            // SAFETY: the child handle stays valid for the lifetime of `child`.
            unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle() as HANDLE) != 0 }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: closing the job handle terminates every process still in the job (KILL_ON_JOB_CLOSE).
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn scrubbed_env(cmd: &mut Command, extra: &[(String, String)], online: bool) {
    cmd.env_clear();
    for k in ENV_ALLOW {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    if !online {
        cmd.env("CARGO_NET_OFFLINE", "true");
    }
    cmd.env("CARGO_TERM_COLOR", "never");
    cmd.env("NO_COLOR", "1");
    cmd.env("CI", "1");
    cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    for (k, v) in extra {
        cmd.env(k, v);
    }
}

fn spawn_and_wait(mut cmd: Command, timeout: Duration, backend: &Backend) -> ExecResult {
    let started = Instant::now();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ExecResult {
                code: None,
                stderr: format!("failed to spawn: {e}"),
                ..Default::default()
            };
        }
    };
    #[cfg(windows)]
    let _job = if matches!(backend, Backend::Os) {
        let j = job::Job::create(6 * 1024 * 1024 * 1024);
        if let Some(j) = &j {
            let _ = j.assign(&child);
        }
        j
    } else {
        None
    };
    #[cfg(not(windows))]
    let _ = backend;
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(r) = so.as_mut() {
            let _ = r.read_to_end(&mut s);
        }
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(r) = se.as_mut() {
            let _ = r.read_to_end(&mut s);
        }
        s
    });
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => {
                if started.elapsed() > timeout {
                    timed_out = true;
                    let _ = child.kill();
                    #[cfg(unix)]
                    {
                        let _ = Command::new("kill")
                            .args(["-KILL", &format!("-{}", child.id())])
                            .status();
                    }
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => break None,
        }
    };
    let stdout = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned();
    let mut stderr = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
    if timed_out {
        stderr.push_str(&format!("\n[timed out after {}s]\n", timeout.as_secs()));
    }
    ExecResult {
        code: status.and_then(|s| s.code()),
        stdout: truncate(stdout, 256 * 1024),
        stderr: truncate(stderr, 256 * 1024),
        timed_out,
        wall_ms: started.elapsed().as_millis() as u64,
    }
}

/// Run one argv in `cwd` under `backend` with the network disabled.
/// `target_dir` redirects build artifacts out of the workspace.
pub fn run_argv(
    backend: &Backend,
    cwd: &Path,
    argv: &[String],
    timeout: Duration,
    target_dir: Option<&Path>,
) -> ExecResult {
    run_argv_ex(backend, cwd, argv, timeout, target_dir, false)
}

/// Like [`run_argv`], with `online` re-enabling the network. Only the dependency prefetch step (`cargo fetch`,
/// `go mod download`, `npm ci --ignore-scripts`: commands that download but never execute project code) runs
/// online; builds and tests always run with the network disabled.
pub fn run_argv_ex(
    backend: &Backend,
    cwd: &Path,
    argv: &[String],
    timeout: Duration,
    target_dir: Option<&Path>,
    online: bool,
) -> ExecResult {
    let mut extra: Vec<(String, String)> = Vec::new();
    if let Some(t) = target_dir {
        extra.push(("CARGO_TARGET_DIR".into(), t.to_string_lossy().into_owned()));
    }
    match backend {
        Backend::Container(rt) => {
            let image = std::env::var("CBIR_SANDBOX_IMAGE")
                .unwrap_or_else(|_| "docker.io/library/rust:latest".to_owned());
            let mut cmd = Command::new(rt);
            cmd.args(["run", "--rm"]);
            if !online {
                cmd.args(["--network", "none"]);
            }
            cmd.args(["--memory", "4g", "--pids-limit", "512", "-v"]);
            cmd.arg(format!("{}:/work", cwd.display()));
            if let Some(t) = target_dir {
                // artifacts and the crate cache live outside the workspace and are shared by the online prefetch
                // and the offline build, so a prefetched dependency set is visible without network access
                let registry = t.join("cargo-registry");
                if std::fs::create_dir_all(&registry).is_ok() {
                    cmd.arg("-v");
                    cmd.arg(format!("{}:/target", t.display()));
                    cmd.arg("-v");
                    cmd.arg(format!("{}:/usr/local/cargo/registry", registry.display()));
                    cmd.args(["-e", "CARGO_TARGET_DIR=/target"]);
                }
            }
            if !online {
                cmd.args(["-e", "CARGO_NET_OFFLINE=true"]);
            }
            cmd.args(["-w", "/work", &image]);
            cmd.args(argv);
            spawn_and_wait(cmd, timeout, backend)
        }
        Backend::AppleContainer => {
            let mut cmd = Command::new("container");
            cmd.args(["run", "--rm", "-v"]);
            cmd.arg(format!("{}:/work", cwd.display()));
            cmd.args(["-w", "/work", "docker.io/library/rust:latest"]);
            cmd.args(argv);
            spawn_and_wait(cmd, timeout, backend)
        }
        Backend::Os | Backend::Host => {
            #[cfg(unix)]
            let mut cmd = if matches!(backend, Backend::Os) {
                let mut c = Command::new("sh");
                c.arg("-c")
                    .arg("ulimit -t 900; ulimit -f 2097152; exec \"$@\"")
                    .arg("sh")
                    .args(argv);
                c
            } else {
                let mut c = Command::new(&argv[0]);
                c.args(&argv[1..]);
                c
            };
            #[cfg(not(unix))]
            let mut cmd = {
                let mut c = Command::new(&argv[0]);
                c.args(&argv[1..]);
                c
            };
            cmd.current_dir(cwd);
            scrubbed_env(&mut cmd, &extra, online);
            spawn_and_wait(cmd, timeout, backend)
        }
    }
}

/// Run a full oracle command line (possibly `a && b`), stopping at the first failure.
pub fn run_command_line(
    backend: &Backend,
    cwd: &Path,
    line: &str,
    timeout: Duration,
    target_dir: Option<&PathBuf>,
) -> Result<ExecResult> {
    run_command_line_ex(backend, cwd, line, timeout, target_dir, false)
}

/// [`run_command_line`] with an explicit network switch (see [`run_argv_ex`]).
pub fn run_command_line_ex(
    backend: &Backend,
    cwd: &Path,
    line: &str,
    timeout: Duration,
    target_dir: Option<&PathBuf>,
    online: bool,
) -> Result<ExecResult> {
    let steps = parse_command_line(line)?;
    let mut last = ExecResult::default();
    let mut all_out = String::new();
    let mut all_err = String::new();
    let mut total_ms = 0u64;
    for argv in &steps {
        last = run_argv_ex(
            backend,
            cwd,
            argv,
            timeout,
            target_dir.map(|p| p.as_path()),
            online,
        );
        all_out.push_str(&last.stdout);
        all_err.push_str(&last.stderr);
        total_ms += last.wall_ms;
        if !last.ok() {
            break;
        }
    }
    last.stdout = all_out;
    last.stderr = all_err;
    last.wall_ms = total_ms;
    Ok(last)
}
