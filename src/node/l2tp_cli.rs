//! Local accel-ppp CLI client used to terminate one L2TP session.

use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};

fn cli_args(cli: &str, password: &str, username: &str) -> Result<Vec<String>> {
    let (host, port) = cli
        .rsplit_once(':')
        .with_context(|| format!("L2TP CLI address {cli:?} needs host:port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || port.parse::<u16>().is_err() {
        bail!("L2TP CLI address {cli:?} is invalid");
    }
    let mut args = vec![
        "-H".to_owned(),
        host.to_owned(),
        "-p".to_owned(),
        port.to_owned(),
    ];
    if !password.is_empty() {
        args.push("-P".to_owned());
        args.push(password.to_owned());
    }
    args.extend([
        "terminate".to_owned(),
        "username".to_owned(),
        username.to_owned(),
    ]);
    Ok(args)
}

/// Terminate the given usernames through accel-cmd without blocking the node
/// control loop.
pub fn spawn_terminate(command: String, cli: String, password: String, usernames: Vec<String>) {
    if usernames.is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        for username in usernames {
            let command = command.clone();
            let cli = cli.clone();
            let password = password.clone();
            let target = username.clone();
            let result =
                tokio::task::spawn_blocking(move || terminate(&command, &cli, &password, &target))
                    .await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("L2TP terminate {username}: {error:#}"),
                Err(error) => eprintln!("L2TP terminate task: {error}"),
            }
        }
    });
}

fn terminate(command: &str, cli: &str, password: &str, username: &str) -> Result<()> {
    let args = cli_args(cli, password, username)?;
    let mut last = String::new();
    for attempt in 0..3u64 {
        let output = Command::new(command)
            .args(&args)
            .output()
            .with_context(|| format!("running {command}"))?;
        if output.status.success() {
            return Ok(());
        }
        last = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        std::thread::sleep(Duration::from_millis(200 * (attempt + 1)));
    }
    bail!("{command} failed: {last}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_accel_cmd_arguments() {
        assert_eq!(
            cli_args("127.0.0.1:2001", "", "alice").unwrap(),
            vec![
                "-H",
                "127.0.0.1",
                "-p",
                "2001",
                "terminate",
                "username",
                "alice"
            ]
        );
        assert_eq!(
            cli_args("[::1]:2001", "secret", "bob").unwrap(),
            vec![
                "-H",
                "::1",
                "-p",
                "2001",
                "-P",
                "secret",
                "terminate",
                "username",
                "bob"
            ]
        );
    }

    #[test]
    fn rejects_invalid_cli_addresses() {
        assert!(cli_args("127.0.0.1", "", "alice").is_err());
        assert!(cli_args(":2001", "", "alice").is_err());
    }
}
