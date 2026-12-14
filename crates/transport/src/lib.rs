#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::Read;
use std::process::Stdio;
use std::time::{Duration, Instant};
use thiserror::Error;

const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// External CLI tool invoked by the transport layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProgram {
    Adb,
    Fastboot,
}

impl TransportProgram {
    /// Returns the executable name for this transport program.
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Adb => "adb",
            Self::Fastboot => "fastboot",
        }
    }
}

impl fmt::Display for TransportProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.binary_name())
    }
}

/// Typed, argument-array command specification executed by [`Transport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: TransportProgram,
    pub args: Vec<String>,
    pub read_only: bool,
}

impl CommandSpec {
    /// Builds a read-only `adb shell getprop <key>` specification after validating `key`.
    pub fn adb_getprop(key: &str) -> Result<Self, TransportError> {
        validate_identifier(key, "adb getprop key")?;
        Ok(Self {
            program: TransportProgram::Adb,
            args: vec!["shell".to_string(), "getprop".to_string(), key.to_string()],
            read_only: true,
        })
    }

    /// Builds a read-only `adb shell dumpsys battery` specification.
    pub fn adb_dumpsys_battery() -> Self {
        Self {
            program: TransportProgram::Adb,
            args: vec![
                "shell".to_string(),
                "dumpsys".to_string(),
                "battery".to_string(),
            ],
            read_only: true,
        }
    }

    /// Builds a read-only `fastboot getvar <var>` specification after validating `var`.
    pub fn fastboot_getvar(var: &str) -> Result<Self, TransportError> {
        validate_identifier(var, "fastboot getvar variable")?;
        Ok(Self {
            program: TransportProgram::Fastboot,
            args: vec!["getvar".to_string(), var.to_string()],
            read_only: true,
        })
    }
}

/// Captured process exit status and output streams from executing a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Errors returned by [`Transport`] implementations or specification builders.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("failed to spawn {0}")]
    SpawnFailed(String),
    #[error("{program} exited with status {code}: {stderr}")]
    NonZeroExit {
        program: String,
        code: i32,
        stderr: String,
    },
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid transport argument: {0}")]
    InvalidArgument(String),
    #[error("device disconnected")]
    Disconnected,
    #[error("transport operation timed out")]
    Timeout,
}

/// Boundary trait for executing typed device commands without exposing shell invocation.
pub trait Transport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError>;
}

/// Production [`Transport`] that spawns `adb` or `fastboot` directly via argument arrays.
#[derive(Debug, Clone, Copy)]
pub struct ProcessTransport {
    timeout: Duration,
}

impl Default for ProcessTransport {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }
}

impl ProcessTransport {
    /// Creates a [`ProcessTransport`] enforcing `timeout` on every spawned subprocess.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Returns the configured per-command execution timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl Transport for ProcessTransport {
    fn execute(&self, spec: &CommandSpec) -> Result<CommandOutput, TransportError> {
        let bin = spec.program.binary_name();
        let mut child = std::process::Command::new(bin)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| TransportError::SpawnFailed(format!("{bin}: {err}")))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || read_pipe(stdout_pipe));
        let stderr_handle = std::thread::spawn(move || read_pipe(stderr_pipe));

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(TransportError::Timeout);
                }
                None => std::thread::sleep(POLL_INTERVAL),
            }
        };

        let stdout_bytes = join_pipe_reader(stdout_handle)?;
        let stderr_bytes = join_pipe_reader(stderr_handle)?;
        let status_code = status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

        if !status.success() {
            return Err(TransportError::NonZeroExit {
                program: bin.to_string(),
                code: status_code,
                stderr,
            });
        }

        Ok(CommandOutput {
            status_code,
            stdout,
            stderr,
        })
    }
}

fn read_pipe<R: Read>(pipe: Option<R>) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        reader.read_to_end(&mut buf)?;
    }
    Ok(buf)
}

fn join_pipe_reader(
    handle: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
) -> Result<Vec<u8>, TransportError> {
    let result = handle.join().map_err(|_| {
        TransportError::Io(std::io::Error::other("transport output reader panicked"))
    })?;
    Ok(result?)
}

fn validate_identifier(value: &str, label: &str) -> Result<(), TransportError> {
    if value.is_empty() {
        return Err(TransportError::InvalidArgument(format!(
            "{label} must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(TransportError::InvalidArgument(format!(
            "{label} must not start with '-'"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(TransportError::InvalidArgument(format!(
            "{label} contains invalid characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CommandSpec, ProcessTransport, TransportError, TransportProgram};
    use std::time::Duration;

    #[test]
    fn process_transport_configures_non_zero_timeout() {
        let default_transport = ProcessTransport::default();
        assert!(default_transport.timeout() >= Duration::from_secs(1));

        let custom = ProcessTransport::with_timeout(Duration::from_secs(3));
        assert_eq!(custom.timeout(), Duration::from_secs(3));
    }

    #[test]
    fn valid_getprop_and_getvar_specs_are_read_only() {
        let prop = CommandSpec::adb_getprop("ro.product.device")
            .expect("valid property key should succeed");
        assert_eq!(prop.program, TransportProgram::Adb);
        assert_eq!(prop.args, vec!["shell", "getprop", "ro.product.device"]);
        assert!(prop.read_only);

        let battery = CommandSpec::adb_dumpsys_battery();
        assert_eq!(battery.program, TransportProgram::Adb);
        assert_eq!(battery.args, vec!["shell", "dumpsys", "battery"]);
        assert!(battery.read_only);

        let var = CommandSpec::fastboot_getvar("current-slot")
            .expect("valid fastboot var should succeed");
        assert_eq!(var.program, TransportProgram::Fastboot);
        assert_eq!(var.args, vec!["getvar", "current-slot"]);
        assert!(var.read_only);
    }

    #[test]
    fn invalid_identifiers_are_rejected() {
        for bad in [
            "",
            "-rf",
            " ro.product.model",
            "ro.product.model ",
            "ro.product;rm",
            "ro/product",
            "var$PATH",
        ] {
            assert!(matches!(
                CommandSpec::adb_getprop(bad),
                Err(TransportError::InvalidArgument(_))
            ));
            assert!(matches!(
                CommandSpec::fastboot_getvar(bad),
                Err(TransportError::InvalidArgument(_))
            ));
        }
    }
}
