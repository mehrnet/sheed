//! Local halfmt/MTProto control API client.
//!
//! halfmt exposes a loopback HTTP API with per-user create/update/disable
//! operations. Disabling a user closes their active runtime sessions, so the
//! node can cut one subscription off without restarting the shared process.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Disable(String),
    Upsert { username: String, secret: String },
}

/// Build the changes needed to move halfmt's live user set to `current`.
pub fn diff(
    previous: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<Change> {
    let mut changes = Vec::new();
    for (username, old_secret) in previous {
        match current.get(username) {
            Some(new_secret) if new_secret == old_secret => {}
            Some(new_secret) => {
                changes.push(Change::Disable(username.clone()));
                changes.push(Change::Upsert {
                    username: username.clone(),
                    secret: new_secret.clone(),
                });
            }
            None => changes.push(Change::Disable(username.clone())),
        }
    }
    for (username, secret) in current {
        if !previous.contains_key(username) {
            changes.push(Change::Upsert {
                username: username.clone(),
                secret: secret.clone(),
            });
        }
    }
    changes
}

pub fn spawn_sync(api: String, auth: String, changes: Vec<Change>) {
    if changes.is_empty() || api.trim().is_empty() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        for change in changes {
            if let Err(error) = apply(&api, &auth, &change).await {
                eprintln!("halfmt control {api}: {error:#}");
            }
        }
    });
}

async fn apply(api: &str, auth: &str, change: &Change) -> Result<()> {
    let mut last = None;
    for attempt in 0..3u64 {
        let result = match change {
            Change::Disable(username) => {
                request(api, auth, "POST", &user_path(username, "disable"), &[]).await
            }
            Change::Upsert { username, secret } => {
                let body = serde_json::to_vec(&serde_json::json!({
                    "username": username,
                    "secret": secret,
                    "enabled": true,
                }))
                .context("encoding halfmt user")?;
                match request(api, auth, "POST", "/v1/users", &body).await {
                    Ok(_) => Ok(()),
                    Err(_) => {
                        let body = serde_json::to_vec(&serde_json::json!({
                            "secret": secret,
                            "enabled": true,
                        }))
                        .context("encoding halfmt user update")?;
                        request(api, auth, "PATCH", &user_path(username, ""), &body).await
                    }
                }
            }
        };
        match result {
            Ok(_) => return Ok(()),
            Err(error) => {
                last = Some(error);
                tokio::time::sleep(Duration::from_millis(200 * (attempt + 1))).await;
            }
        }
    }
    Err(last.expect("halfmt retry error"))
}

fn user_path(username: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        format!("/v1/users/{username}")
    } else {
        format!("/v1/users/{username}/{suffix}")
    }
}

async fn request(api: &str, auth: &str, method: &str, path: &str, body: &[u8]) -> Result<()> {
    let mut stream = TcpStream::connect(api)
        .await
        .with_context(|| format!("connecting to halfmt API at {api}"))?;
    let authorization = if auth.is_empty() {
        String::new()
    } else {
        format!("Authorization: {auth}\r\n")
    };
    let content = if body.is_empty() {
        "Content-Length: 0\r\n".to_owned()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {api}\r\n{authorization}{content}Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .context("writing halfmt API request")?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .context("writing halfmt API body")?;
    }
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .context("reading halfmt API response")?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("halfmt API response has no header terminator")?;
    let headers =
        std::str::from_utf8(&response[..split]).context("halfmt API headers are not UTF-8")?;
    let status = headers.lines().next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .context("halfmt API response has no status code")?;
    if !(200..300).contains(&code) {
        bail!("halfmt API returned {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_disables_removed_and_updates_changed_users() {
        let previous = BTreeMap::from([
            ("alice".into(), "a".into()),
            ("bob".into(), "b".into()),
            ("carol".into(), "c".into()),
        ]);
        let current = BTreeMap::from([
            ("alice".into(), "a".into()),
            ("bob".into(), "b2".into()),
            ("dave".into(), "d".into()),
        ]);
        assert_eq!(
            diff(&previous, &current),
            vec![
                Change::Disable("bob".into()),
                Change::Upsert {
                    username: "bob".into(),
                    secret: "b2".into(),
                },
                Change::Disable("carol".into()),
                Change::Upsert {
                    username: "dave".into(),
                    secret: "d".into(),
                },
            ]
        );
    }

    #[test]
    fn user_paths_are_stable() {
        assert_eq!(user_path("alice", ""), "/v1/users/alice");
        assert_eq!(user_path("alice", "disable"), "/v1/users/alice/disable");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disables_one_user_over_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 1024];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]);
            assert!(
                request.starts_with("POST /v1/users/alice/disable "),
                "{request}"
            );
            assert!(request.contains("Authorization: secret"), "{request}");
            stream
                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        apply(
            &format!("127.0.0.1:{port}"),
            "secret",
            &Change::Disable("alice".into()),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }
}
