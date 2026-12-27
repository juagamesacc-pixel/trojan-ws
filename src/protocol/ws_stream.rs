use crate::protocol::trojan::TrojanError;
use bytes::Bytes;
use futures_util::stream::SplitStream;
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// High-efficiency buffered reader over a split WebSocket receive half.
/// Handles arbitrary frame coalescing and fragmentation without extra heap churn.
pub struct WsBufferedReader<S> {
    rx: SplitStream<WebSocketStream<S>>,
    buf: Bytes,
    offset: usize,
    eof: bool,
}

impl<S> WsBufferedReader<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(rx: SplitStream<WebSocketStream<S>>) -> Self {
        Self {
            rx,
            buf: Bytes::new(),
            offset: 0,
            eof: false,
        }
    }

    /// Return the next available non-empty chunk from the WS stream, or `None` on clean EOF.
    /// Automatically skips empty frames and responds to protocol control frames via tungstenite.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, TrojanError> {
        if self.offset < self.buf.len() {
            let chunk = self.buf.slice(self.offset..);
            self.offset = self.buf.len();
            return Ok(Some(chunk));
        }
        if self.eof {
            return Ok(None);
        }

        loop {
            match self.rx.next().await {
                Some(Ok(Message::Binary(data))) => {
                    if !data.is_empty() {
                        return Ok(Some(data));
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    // Some clients send non-binary frames only on probe/error; convert zero-copy.
                    let bytes: Bytes = text.into();
                    if !bytes.is_empty() {
                        return Ok(Some(bytes));
                    }
                }
                Some(Ok(Message::Close(_))) | None => {
                    self.eof = true;
                    return Ok(None);
                }
                Some(Ok(Message::Ping(_)))
                | Some(Ok(Message::Pong(_)))
                | Some(Ok(Message::Frame(_))) => {
                    // Handled automatically by tungstenite; continue polling.
                    continue;
                }
                Some(Err(e)) => {
                    self.eof = true;
                    return Err(TrojanError::Ws(e));
                }
            }
        }
    }

    /// Fill `dst` completely from buffered + incoming WebSocket frames.
    pub async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), TrojanError> {
        while !dst.is_empty() {
            if self.offset < self.buf.len() {
                let avail = self.buf.len() - self.offset;
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&self.buf[self.offset..self.offset + n]);
                self.offset += n;
                dst = &mut dst[n..];
                continue;
            }

            match self.next_chunk().await? {
                Some(chunk) => {
                    self.buf = chunk;
                    self.offset = 0;
                }
                None => return Err(TrojanError::UnexpectedEof),
            }
        }
        Ok(())
    }

    /// Drain any leftover buffered bytes (initial payload sent in the same WS frame as the header).
    pub fn take_buffered(&mut self) -> Option<Bytes> {
        if self.offset < self.buf.len() {
            let chunk = self.buf.slice(self.offset..);
            self.offset = self.buf.len();
            Some(chunk)
        } else {
            None
        }
    }
}
