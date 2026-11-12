//! Core process supervision.
//!
//! Long-running cores (OpenVPN, L2TP helpers, Xray, halfmt) are children of
//! the node process. The supervisor starts them without a shell, appends their
//! output to a bounded-by-rotation log file, and reaps them on shutdown.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone)]
pub struct ProcessSpec {
    pub name: String,
    pub program: String,
    pub args: Vec<String>,
    pub workdir: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    pub log_path: PathBuf,
}

impl ProcessSpec {
    pub fn new(name: impl Into<String>, program: impl Into<String>, log_path: PathBuf) -> Self {
        Self {
            name: name.into(),
            program: program.into(),
            args: Vec::new(),
            workdir: None,
            env: Vec::new(),
            log_path,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn workdir(mut self, path: impl Into<PathBuf>) -> Self {
        self.workdir = Some(path.into());
        self
    }

    pub fn env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStatus {
    pub name: String,
    pub running: bool,
    pub pid: Option<u32>,
}

pub struct ProcessSupervisor {
    spec: ProcessSpec,
    child: Option<Child>,
}

impl ProcessSupervisor {
    pub fn new(spec: ProcessSpec) -> Self {
        Self { spec, child: None }
    }

    pub fn spec(&self) -> &ProcessSpec {
        &self.spec
    }

    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                self.child = None;
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub fn status(&mut self) -> ProcessStatus {
        let running = self.is_running();
        ProcessStatus {
            name: self.spec.name.clone(),
            running,
            pid: if running {
                self.child.as_ref().map(Child::id)
            } else {
                None
            },
        }
    }

    pub fn start(&mut self) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        if let Some(parent) = self.spec.log_path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.spec.log_path)
            .with_context(|| format!("opening {}", self.spec.log_path.display()))?;
        let log_err = log
            .try_clone()
            .with_context(|| format!("cloning {}", self.spec.log_path.display()))?;
        let mut command = Command::new(&self.spec.program);
        command
            .args(&self.spec.args)
            .envs(
                self.spec
                    .env
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        if let Some(workdir) = &self.spec.workdir {
            command.current_dir(workdir);
        }
        let child = command
            .spawn()
            .with_context(|| format!("starting {}", self.spec.program))?;
        eprintln!(
            "started {} core {} (pid {})",
            self.spec.name,
            self.spec.program,
            child.id()
        );
        self.child = Some(child);
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(error) => {
                return Err(error).with_context(|| format!("checking {} core", self.spec.name));
            }
        }
        if let Err(error) = child.kill() {
            bail!("stopping {} core: {error}", self.spec.name);
        }
        child
            .wait()
            .with_context(|| format!("waiting for {} core", self.spec.name))?;
        eprintln!("stopped {} core", self.spec.name);
        Ok(())
    }

    pub fn restart(&mut self) -> Result<()> {
        self.stop()?;
        self.start()
    }

    /// Send a signal to the running child without restarting it.
    pub fn signal(&mut self, signal: &str) -> Result<()> {
        let pid = match self.status() {
            ProcessStatus {
                running: true,
                pid: Some(pid),
                ..
            } => pid,
            _ => return Ok(()),
        };
        let output = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("signalling {} core", self.spec.name))?;
        if !output.status.success() {
            bail!(
                "signalling {} core failed: {}",
                self.spec.name,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn log_path(&self) -> &Path {
        &self.spec.log_path
    }
}

impl Drop for ProcessSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    fn sleep_spec(dir: &Path) -> ProcessSpec {
        ProcessSpec::new("test", "sleep", dir.join("test.log"))
            .arg("30")
            .workdir(dir)
    }

    #[test]
    fn starts_and_stops_a_child() {
        let dir = tempfile::tempdir().unwrap();
        let mut supervisor = ProcessSupervisor::new(sleep_spec(dir.path()));
        supervisor.start().unwrap();
        let status = supervisor.status();
        assert!(status.running);
        assert!(status.pid.is_some());
        assert!(dir.path().join("test.log").exists());
        supervisor.stop().unwrap();
        assert!(!supervisor.status().running);
    }

    #[test]
    fn restart_replaces_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let mut supervisor = ProcessSupervisor::new(sleep_spec(dir.path()));
        supervisor.start().unwrap();
        let first = supervisor.status().pid;
        supervisor.restart().unwrap();
        let second = supervisor.status().pid;
        assert!(second.is_some());
        assert_ne!(first, second);
        supervisor.stop().unwrap();
    }

    #[test]
    fn start_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut supervisor = ProcessSupervisor::new(sleep_spec(dir.path()));
        supervisor.start().unwrap();
        let pid = supervisor.status().pid;
        supervisor.start().unwrap();
        assert_eq!(supervisor.status().pid, pid);
        supervisor.stop().unwrap();
    }

    #[test]
    fn reaps_an_exited_child() {
        let dir = tempfile::tempdir().unwrap();
        let spec = ProcessSpec::new("short", "sleep", dir.path().join("short.log")).arg("0");
        let mut supervisor = ProcessSupervisor::new(spec);
        supervisor.start().unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(!supervisor.is_running());
        assert!(!supervisor.status().running);
    }
}
