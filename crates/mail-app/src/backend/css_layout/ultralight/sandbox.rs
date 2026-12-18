//! OS-level process isolation for the Ultralight offscreen renderer.
//!
//! Windows enforces a zero-capability AppContainer, a strict Job Object,
//! explicit handle whitelisting, a minimal environment, and process mitigations
//! (failing closed if any step cannot be established). Non-Windows targets
//! currently apply baseline environment clearing and symlink rejection only;
//! kernel sandboxing on macOS/Linux is not yet implemented or verified.

#[cfg(windows)]
mod integrity;
#[cfg(not(windows))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use unix as imp;
#[cfg(windows)]
use windows as imp;

#[cfg(all(test, windows))]
pub(super) use windows::{compile_test_probe, is_process_alive};

#[cfg(all(test, windows))]
pub(super) use integrity::{PinnedHelper, verify_runtime_dir, verify_runtime_dir_with_policy};

use std::path::Path;

#[derive(Clone, Copy)]
pub(super) struct PipeHandle {
    #[cfg(windows)]
    raw: usize,
}

impl PipeHandle {
    #[cfg(windows)]
    pub(super) fn from_file(file: &std::fs::File) -> Self {
        use std::os::windows::io::AsRawHandle;
        Self {
            raw: file.as_raw_handle() as usize,
        }
    }

    #[cfg(not(windows))]
    pub(super) fn from_file(_file: &std::fs::File) -> Self {
        Self {}
    }

    #[cfg(windows)]
    pub(super) fn raw(self) -> usize {
        self.raw
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub(super) enum SpawnError {
    IntegrityFailed(&'static str),
    SandboxInit(&'static str, u32),
    SandboxAcl(&'static str, u32),
    SandboxJob(&'static str, u32),
    SandboxLaunch(&'static str, u32),
    Io(&'static str, i32),
}

impl SpawnError {
    pub(super) fn is_integrity_failure(&self) -> bool {
        matches!(self, Self::IntegrityFailed(..))
    }

    pub(super) fn is_sandbox_failure(&self) -> bool {
        !matches!(self, Self::Io(..) | Self::IntegrityFailed(..))
    }

    pub(super) fn log_sanitized(&self) {
        match self {
            Self::IntegrityFailed(stage) => {
                tracing::warn!(stage, "ultralight sdk integrity verification failed");
            }
            Self::SandboxInit(stage, code) => {
                tracing::warn!(
                    stage,
                    code = format_args!("0x{code:08x}"),
                    "ultralight sandbox init failed"
                );
            }
            Self::SandboxAcl(stage, code) => {
                tracing::warn!(stage, code, "ultralight sandbox runtime ACL failed");
            }
            Self::SandboxJob(stage, code) => {
                tracing::warn!(stage, code, "ultralight sandbox job object failed");
            }
            Self::SandboxLaunch(stage, code) => {
                tracing::warn!(stage, code, "ultralight sandbox launch failed");
            }
            Self::Io(stage, code) => {
                tracing::warn!(stage, code, "ultralight helper io setup failed");
            }
        }
    }
}

pub(super) struct SandboxedProcess {
    inner: imp::SandboxedProcess,
}

impl SandboxedProcess {
    pub(super) fn spawn(path: &Path) -> Result<Self, SpawnError> {
        imp::SandboxedProcess::spawn(path).map(|inner| Self { inner })
    }

    pub(super) fn take_stdio(&mut self) -> Option<(std::fs::File, std::fs::File)> {
        self.inner.take_stdio()
    }

    pub(super) fn restore_stdio(&mut self, stdin: std::fs::File, stdout: std::fs::File) {
        self.inner.restore_stdio(stdin, stdout);
    }

    pub(super) fn cancel_io(&self, stdin_handle: PipeHandle, stdout_handle: PipeHandle) {
        self.inner.cancel_io(stdin_handle, stdout_handle);
    }

    pub(super) fn terminate(&mut self) {
        self.inner.terminate();
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn pid(&self) -> u32 {
        self.inner.pid()
    }

    #[cfg(all(test, windows))]
    pub(super) fn peak_job_memory_bytes(&self) -> Option<usize> {
        self.inner.peak_job_memory_bytes()
    }
}
