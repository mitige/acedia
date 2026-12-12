#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::process::Command;

const OUTPUT_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub allow_network: bool,
    pub proxy: Option<String>,
    /// a socks5 url for tools that cannot use an http proxy.
    pub socks_proxy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionResult {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub output_truncated: bool,
}

#[derive(Clone, Debug)]
pub enum ExecutionBackend {
    Disabled,
    Bubblewrap { executable: PathBuf },
    LocalDevelopmentOnly,
}

#[derive(Error, Debug)]
pub enum ExecutionError {
    #[error("agent execution is disabled until an isolated backend is selected")]
    Disabled,
    #[error("execution argv must contain an executable")]
    EmptyCommand,
    #[error("working directory is not a directory")]
    InvalidWorkingDirectory,
    #[error("execution io failed: {0}")]
    Io(#[from] std::io::Error),
}

impl ExecutionBackend {
    pub fn command(&self, request: &ExecutionRequest) -> Result<Command, ExecutionError> {
        let executable = request.argv.first().ok_or(ExecutionError::EmptyCommand)?;
        if !request.cwd.is_dir() {
            return Err(ExecutionError::InvalidWorkingDirectory);
        }
        if request.argv.iter().any(|arg| arg.contains('\0')) {
            return Err(ExecutionError::EmptyCommand);
        }
        match self {
            Self::Disabled => Err(ExecutionError::Disabled),
            Self::LocalDevelopmentOnly => {
                let mut command = Command::new(executable);
                command.args(&request.argv[1..]);
                command.current_dir(&request.cwd);
                command.env_clear();
                command.envs(&request.environment);
                if let Some(proxy) = &request.proxy {
                    // every protocol goes to the recording proxy; loopback
                    // is not exempted so local targets are recorded too.
                    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                        command.env(name, proxy);
                    }
                    command.env("NO_PROXY", "");
                }
                // tools that cannot use an http proxy get the socks5 listener.
                let socks = request.socks_proxy.as_ref().or(request.proxy.as_ref());
                if let Some(socks) = socks {
                    for name in ["ALL_PROXY", "all_proxy"] {
                        command.env(name, socks);
                    }
                }
                Ok(command)
            }
            Self::Bubblewrap { executable: bwrap } => {
                let mut command = Command::new(bwrap);
                command.args([
                    "--die-with-parent",
                    "--new-session",
                    "--unshare-user",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--unshare-uts",
                    "--unshare-cgroup",
                    "--cap-drop",
                    "ALL",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "--tmpfs",
                    "/tmp",
                ]);
                if !request.allow_network {
                    command.arg("--unshare-net");
                }
                for directory in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/nix/store"] {
                    if Path::new(directory).exists() {
                        command.args(["--ro-bind", directory, directory]);
                    }
                }
                command.arg("--bind").arg(&request.cwd).arg(&request.cwd);
                command.arg("--chdir").arg(&request.cwd);
                command.arg("--clearenv");
                if let Some(proxy) = &request.proxy {
                    command.args([
                        "--setenv",
                        "HTTP_PROXY",
                        proxy,
                        "--setenv",
                        "HTTPS_PROXY",
                        proxy,
                    ]);
                }
                command.arg("--").arg(executable).args(&request.argv[1..]);
                Ok(command)
            }
        }
    }

    pub async fn execute(
        &self,
        request: &ExecutionRequest,
    ) -> Result<ExecutionResult, ExecutionError> {
        let mut command = self.command(request)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = command.spawn()?;
        let timer = Instant::now();
        let timeout = Duration::from_millis(request.timeout_ms.clamp(100, 3_600_000));
        let result = tokio::time::timeout(timeout, child.wait_with_output()).await;
        let output = match result {
            Ok(output) => output?,
            Err(_) => {
                return Ok(ExecutionResult {
                    status: None,
                    stdout: Vec::new(),
                    stderr: b"execution exceeded its deadline".to_vec(),
                    duration_ms: timer.elapsed().as_millis() as u64,
                    timed_out: true,
                    output_truncated: false,
                });
            }
        };
        let mut stdout = output.stdout;
        let mut stderr = output.stderr;
        let truncated = stdout.len() > OUTPUT_LIMIT || stderr.len() > OUTPUT_LIMIT;
        stdout.truncate(OUTPUT_LIMIT);
        stderr.truncate(OUTPUT_LIMIT);
        Ok(ExecutionResult {
            status: output.status.code(),
            stdout,
            stderr,
            duration_ms: timer.elapsed().as_millis() as u64,
            timed_out: false,
            output_truncated: truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_backend_fails_closed() {
        let request = ExecutionRequest {
            argv: vec!["/bin/true".into()],
            cwd: PathBuf::from("/tmp"),
            environment: BTreeMap::new(),
            timeout_ms: 1000,
            allow_network: false,
            proxy: None,
            socks_proxy: None,
        };
        assert!(matches!(
            ExecutionBackend::Disabled.execute(&request).await,
            Err(ExecutionError::Disabled)
        ));
    }

    #[test]
    fn a_local_command_reaches_the_network_only_through_the_recording_proxy() {
        let backend = ExecutionBackend::LocalDevelopmentOnly;
        let request = |proxy: Option<&str>| ExecutionRequest {
            argv: vec!["/bin/true".into()],
            cwd: PathBuf::from("/tmp"),
            environment: BTreeMap::new(),
            timeout_ms: 1000,
            allow_network: false,
            proxy: proxy.map(str::to_owned),
            socks_proxy: None,
        };
        let plain = backend.command(&request(None)).unwrap();
        assert!(
            plain
                .as_std()
                .get_envs()
                .all(|(name, _)| name != "HTTPS_PROXY")
        );
        let proxied = backend
            .command(&request(Some("http://task:token@127.0.0.1:8788")))
            .unwrap();
        let environment: BTreeMap<String, Option<String>> = proxied
            .as_std()
            .get_envs()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            environment.get("HTTPS_PROXY").map(|value| value.as_deref()),
            Some(Some("http://task:token@127.0.0.1:8788"))
        );
        assert_eq!(
            environment.get("NO_PROXY").map(|value| value.as_deref()),
            Some(Some(""))
        );
        // the bubblewrap backend never receives network access from a proxy.
        let sandbox = ExecutionBackend::Bubblewrap {
            executable: PathBuf::from("bwrap"),
        };
        let mut sealed = request(Some("http://task:token@127.0.0.1:8788"));
        sealed.allow_network = true;
        let command = sandbox.command(&sealed).unwrap();
        let args: Vec<String> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(!args.contains(&"--unshare-net".to_owned()));
        assert!(args.contains(&"--setenv".to_owned()));
    }

    #[test]
    fn bubblewrap_never_runs_a_shell_and_contains_filesystem() {
        let backend = ExecutionBackend::Bubblewrap {
            executable: PathBuf::from("bwrap"),
        };
        let request = ExecutionRequest {
            argv: vec![
                "/usr/bin/printf".into(),
                "%s".into(),
                "hello; not a command".into(),
            ],
            cwd: PathBuf::from("/tmp"),
            environment: BTreeMap::new(),
            timeout_ms: 1000,
            allow_network: false,
            proxy: None,
            socks_proxy: None,
        };
        let command = backend.command(&request).unwrap();
        assert_eq!(command.as_std().get_program(), "bwrap");
        let args: Vec<String> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"--unshare-net".into()));
        assert!(args.contains(&"--ro-bind".into()));
        assert_eq!(
            args.last().map(String::as_str),
            Some("hello; not a command")
        );
    }
}
