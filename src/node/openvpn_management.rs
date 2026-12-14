//! Local OpenVPN management client used to kill one client session.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use anyhow::{Context, Result, bail};

fn parse_address(address: &str) -> Result<(&str, u16)> {
    let (host, port) = address
        .rsplit_once(':')
        .with_context(|| format!("OpenVPN management address {address:?} needs host:port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = port
        .parse::<u16>()
        .with_context(|| format!("OpenVPN management port {port:?} is invalid"))?;
    if host.is_empty() {
        bail!("OpenVPN management address {address:?} is invalid");
    }
    Ok((host, port))
}

/// Kill the OpenVPN client whose common name matches `username`.
pub fn spawn_kill(address: String, username: String) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let target = username.clone();
        let result = tokio::task::spawn_blocking(move || kill(&address, &target)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("OpenVPN kill {username}: {error:#}"),
            Err(error) => eprintln!("OpenVPN kill task: {error}"),
        }
    });
}

fn kill(address: &str, username: &str) -> Result<()> {
    let (host, port) = parse_address(address)?;
    let mut last = String::new();
    for attempt in 0..3u64 {
        match kill_once(host, port, username) {
            Ok(()) => return Ok(()),
            Err(error) => {
                last = format!("{error:#}");
                std::thread::sleep(Duration::from_millis(200 * (attempt + 1)));
            }
        }
    }
    bail!("{last}");
}

fn kill_once(host: &str, port: u16, username: &str) -> Result<()> {
    let mut stream = TcpStream::connect((host, port))
        .with_context(|| format!("connecting to OpenVPN management {host}:{port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    // Drain the banner/prompt before sending the command.
    let mut banner = [0u8; 4096];
    let _ = stream.read(&mut banner);
    stream
        .write_all(format!("kill {username}\n").as_bytes())
        .context("writing OpenVPN kill command")?;
    stream.flush()?;
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buffer[..read]);
                if response.windows(7).any(|window| window == b"SUCCESS")
                    || response.windows(5).any(|window| window == b"ERROR")
                {
                    break;
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(error) => return Err(error).context("reading OpenVPN management response"),
        }
    }
    let text = String::from_utf8_lossy(&response);
    if text.contains("ERROR") {
        // The user may have disconnected between the policy update and this
        // command. `common name ... not found` means there is nothing to kill,
        // so treat it as success instead of logging/retrying.
        if text.to_ascii_lowercase().contains("not found") {
            return Ok(());
        }
        bail!("OpenVPN management rejected kill {username}: {text}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_management_addresses() {
        assert_eq!(
            parse_address("127.0.0.1:7505").unwrap(),
            ("127.0.0.1", 7505)
        );
        assert_eq!(parse_address("[::1]:7505").unwrap(), ("::1", 7505));
        assert!(parse_address("127.0.0.1").is_err());
        assert!(parse_address(":7505").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_client_is_already_gone() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b">INFO:OpenVPN Management Interface\r\n")
                .await
                .unwrap();
            let mut request = vec![0u8; 256];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"ERROR: common name 'alice' not found\r\n")
                .await
                .unwrap();
        });
        kill_once("127.0.0.1", port, "alice").unwrap();
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sends_a_kill_command() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b">INFO:OpenVPN Management Interface\r\n")
                .await
                .unwrap();
            let mut request = vec![0u8; 256];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]);
            assert_eq!(request, "kill alice\n");
            stream
                .write_all(b"SUCCESS: common name 'alice' found, client killed\r\n")
                .await
                .unwrap();
        });
        kill_once("127.0.0.1", port, "alice").unwrap();
        server.await.unwrap();
    }
}
