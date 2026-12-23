//! WebSocket-to-byte-stream bridge shared by node and reverse control.
//!
//! The WebSocket is owned by one task. Splitting it with
//! `futures_util::StreamExt::split` would share a lock between the read and
//! write halves, so a half blocked on a full pipe could starve the other and a
//! closed peer might never be observed.

use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

/// How long a control peer may be silent before the connection is abandoned.
///
/// Nodes report roughly once per second. A proxy can keep a half-open TCP
/// connection alive forever, so both ends need an idle guard to notice a
/// disappeared peer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Byte stream backed by two channels.
///
/// Unlike `tokio::io::duplex`, dropping one direction closes it immediately:
/// the reader observes end-of-file as soon as the writer is gone, which is what
/// lets the control session notice a closed peer.
pub(crate) struct ChannelStream {
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
    buffer: Vec<u8>,
    offset: usize,
    closed: bool,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.buffer.len() {
                let remaining = &self.buffer[self.offset..];
                let take = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..take]);
                self.offset += take;
                if self.offset == self.buffer.len() {
                    self.buffer.clear();
                    self.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match self.inbound.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    self.buffer = data;
                    self.offset = 0;
                }
                Poll::Ready(None) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.outbound.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Bridge a WebSocket to a byte stream for the control protocol.
pub(crate) fn websocket_bridge<S>(ws: WebSocketStream<S>) -> ChannelStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (inbound_tx, inbound) = mpsc::channel::<Vec<u8>>(32);
    let (outbound, mut outbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut ws = ws;
        let mut last_rx = Instant::now();
        let mut idle = tokio::time::interval(Duration::from_secs(15));
        idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                message = ws.next() => match message {
                    Some(Ok(Message::Binary(data))) => {
                        last_rx = Instant::now();
                        if inbound_tx.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                },
                _ = idle.tick() => {
                    if last_rx.elapsed() > IDLE_TIMEOUT {
                        break;
                    }
                },
                data = outbound_rx.recv() => match data {
                    Some(data) => {
                        if ws.send(Message::Binary(data.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
    });

    ChannelStream {
        inbound,
        outbound,
        buffer: Vec::new(),
        offset: 0,
        closed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn channel_stream_roundtrips_and_signals_eof() {
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(4);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut stream = ChannelStream {
            inbound: in_rx,
            outbound: out_tx,
            buffer: Vec::new(),
            offset: 0,
            closed: false,
        };

        stream.write_all(b"hello").await.unwrap();
        assert_eq!(out_rx.recv().await.unwrap(), b"hello".to_vec());

        in_tx.send(b"world".to_vec()).await.unwrap();
        let mut read = [0u8; 5];
        stream.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"world");

        drop(in_tx);
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);

        drop(out_rx);
        let error = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
}
