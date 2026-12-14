//! Length-prefixed framing for the control protocol.
//!
//! One frame is a big-endian `u32` payload length followed by that many bytes
//! of a postcard-encoded [`crate::control::protocol::Message`]. A clean EOF between
//! frames is `Ok(None)`; a partial frame is an error.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::control::protocol::{self, Message, ProtocolError};

/// Read the next frame payload. Returns `None` on a clean EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, ProtocolError> {
    let mut len_bytes = [0u8; 4];
    if !read_exact_or_eof(reader, &mut len_bytes).await? {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    if len > max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    if !read_exact_or_eof(reader, &mut payload).await? {
        return Err(ProtocolError::TruncatedFrame);
    }
    Ok(Some(payload))
}

/// Write one frame payload and flush it.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_frame_bytes: usize,
) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Err(ProtocolError::EmptyFrame);
    }
    if payload.len() > max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Encode and write one protocol message.
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
    max_frame_bytes: usize,
) -> Result<(), ProtocolError> {
    let payload = protocol::encode(message)?;
    write_frame(writer, &payload, max_frame_bytes).await
}

/// Read and decode one protocol message. Returns `None` on a clean EOF.
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Message>, ProtocolError> {
    match read_frame(reader, max_frame_bytes).await? {
        Some(payload) => Ok(Some(protocol::decode(&payload)?)),
        None => Ok(None),
    }
}

/// Fill `buf` completely. Returns `false` only when EOF occurred before any
/// byte was read; a partial read followed by EOF is a truncated frame.
async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<bool, ProtocolError> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = reader.read(&mut buf[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(ProtocolError::TruncatedFrame);
        }
        filled += read;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::protocol::{Hello, PROTOCOL_VERSION, Snapshot};

    fn hello() -> Message {
        Message::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            node_id: crate::id::Id::from(1u128),
            epoch: 2,
            software_version: "test".into(),
            auth_token: "test-token".into(),
        })
    }

    #[tokio::test]
    async fn roundtrips_a_message() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_message(&mut a, &hello(), 4096).await.unwrap();
        let got = read_message(&mut b, 4096).await.unwrap().unwrap();
        assert_eq!(got, hello());
    }

    #[tokio::test]
    async fn clean_eof_is_none() {
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        assert!(read_message(&mut b, 4096).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        // Length 10, then only 3 bytes.
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(&[1, 2, 3]).await.unwrap();
        a.shutdown().await.unwrap();
        assert!(matches!(
            read_frame(&mut b, 4096).await,
            Err(ProtocolError::TruncatedFrame)
        ));
    }

    #[tokio::test]
    async fn oversized_and_empty_frames_are_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&0u32.to_be_bytes()).await.unwrap();
        assert!(matches!(
            read_frame(&mut b, 4096).await,
            Err(ProtocolError::EmptyFrame)
        ));

        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&5000u32.to_be_bytes()).await.unwrap();
        assert!(matches!(
            read_frame(&mut b, 4096).await,
            Err(ProtocolError::FrameTooLarge(5000))
        ));
    }

    #[tokio::test]
    async fn rejects_an_oversized_write_before_touching_the_socket() {
        let (mut a, _b) = tokio::io::duplex(64);
        assert!(matches!(
            write_frame(&mut a, &[0u8; 65], 64).await,
            Err(ProtocolError::FrameTooLarge(65))
        ));
    }

    #[tokio::test]
    async fn decodes_a_snapshot_after_framing() {
        let snapshot = Message::Snapshot(Snapshot {
            subscription_id: 9,
            epoch: 3,
            version: 1,
            remaining_bytes: 123,
            acked_report_seq: 0,
            enabled: true,
            request_id: None,
        });
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_message(&mut a, &snapshot, 4096).await.unwrap();
        assert_eq!(read_message(&mut b, 4096).await.unwrap(), Some(snapshot));
    }
}
