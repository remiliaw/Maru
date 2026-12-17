//! Baseline process isolation for macOS and Linux.
//!
//! Clears the inherited environment, detaches stderr to null, and rejects
//! symlinked helper binaries. Kernel-level sandboxing (Seatbelt / seccomp) is
//! not yet implemented or verified on non-Windows targets.

use super::{PipeHandle, SpawnError};
use std::{
    fs::{self, File},
    os::fd::{FromRawFd, IntoRawFd},
    path::Path,
    process::{Child, Command, Stdio},
};

pub(super) struct SandboxedProcess {
    child: Child,
    stdin: Option<File>,
    stdout: Option<File>,
}

impl Drop for SandboxedProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

impl SandboxedProcess {
    pub(super) fn spawn(path: &Path) -> Result<Self, SpawnError> {
        let dir = path
            .parent()
            .ok_or(SpawnError::SandboxAcl("missing_parent", 0))?;
        let meta = fs::symlink_metadata(path)
            .map_err(|err| SpawnError::Io("stat_helper", err.raw_os_error().unwrap_or(0)))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(SpawnError::SandboxAcl("helper_symlink_or_type", 0));
        }
        let dir_meta = fs::symlink_metadata(dir)
            .map_err(|err| SpawnError::Io("stat_helper_dir", err.raw_os_error().unwrap_or(0)))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(SpawnError::SandboxAcl("dir_symlink_or_type", 0));
        }

        let mut command = Command::new(path);
        command
            .arg("--reuse")
            .current_dir(dir)
            .env_clear()
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = command
            .spawn()
            .map_err(|err| SpawnError::Io("spawn_helper", err.raw_os_error().unwrap_or(0)))?;
        let stdin = child
            .stdin
            .take()
            .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) });
        let stdout = child
            .stdout
            .take()
            .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) });
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    pub(super) fn take_stdio(&mut self) -> Option<(File, File)> {
        Some((self.stdin.take()?, self.stdout.take()?))
    }

    pub(super) fn restore_stdio(&mut self, stdin: File, stdout: File) {
        self.stdin = Some(stdin);
        self.stdout = Some(stdout);
    }

    pub(super) fn cancel_io(&self, _stdin_handle: PipeHandle, _stdout_handle: PipeHandle) {}

    pub(super) fn terminate(&mut self) {
        self.stdin.take();
        self.stdout.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    #[cfg(test)]
    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }
}
