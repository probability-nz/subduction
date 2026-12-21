//! HTTP long-poll connection implementing [`Transport<Async>`].
//!
//! Unlike the WebSocket transport, there are no background listener/sender
//! tasks. Instead, the HTTP server's request handlers directly push to and
//! pull from the internal channels:
//!
//! ```text
//! POST /lp/send   ──► inbound_writer  ──► inbound_reader  ──► recv_bytes()
//! send_bytes()    ──► outbound_tx     ──► outbound_rx      ──► POST /lp/recv
//! ```
//!
//! The `call()` method delegates request-response correlation to the shared
//! [`Multiplexer`], identical to other transports.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use async_lock::Mutex;
use future_form::{FutureForm, Local, Sendable, future_form};
use subduction_core::{peer::id::PeerId, transport::Transport};

use crate::error::{DisconnectionError, RecvError, SendError};

/// Labels each transport's log lines. Unique within the process; it carries
/// no identity (equality compares the shared state itself).
static NEXT_CHAN_ID: AtomicU64 = AtomicU64::new(0);

/// Channel capacity for outbound messages (server → client via `/lp/recv`).
const OUTBOUND_CHANNEL_CAPACITY: usize = 1024;

/// Channel capacity for inbound messages (client → server via `/lp/send`).
const INBOUND_CHANNEL_CAPACITY: usize = 128;

#[derive(Debug)]
pub(crate) enum BodyError {
    Malformed,
    Closed,
}

/// An outbound message, plus its enqueue instant under the `metrics` feature so
/// the drain side can record queue dwell. Without the feature the timestamp
/// field is gone — a zero-overhead newtype, and no `std::time` on wasm.
#[derive(Debug)]
struct Outbound {
    bytes: Vec<u8>,
    #[cfg(feature = "metrics")]
    enqueued: std::time::Instant,
}

impl Outbound {
    // Const-eligible only without `metrics` (`Instant::now()` isn't const).
    #[allow(clippy::missing_const_for_fn)]
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            #[cfg(feature = "metrics")]
            enqueued: std::time::Instant::now(),
        }
    }
}

/// Shared interior state for an HTTP long-poll connection.
///
/// This struct is wrapped in an `Arc` so that clones share the same channels
/// and pending-request map — exactly like the WebSocket transport.
#[derive(Debug)]
struct Inner {
    chan_id: u64,
    peer_id: Option<PeerId>,

    /// Raw bytes from `send_bytes()` / `call()` → picked up by `/lp/recv` handler.
    outbound_tx: async_channel::Sender<Outbound>,
    // A frame that didn't fit must precede the queue, even across cloned handles.
    pending: Mutex<Option<Outbound>>,

    /// Raw bytes from `/lp/send` handler → picked up by `recv_bytes()`.
    inbound_writer: async_channel::Sender<Vec<u8>>,
    inbound_reader: async_channel::Receiver<Vec<u8>>,

    /// Keeps background poll/send tasks alive. Dropping this closes the cancel
    /// channel, which signals the tasks to exit. Set via
    /// [`HttpLongPollTransport::set_cancel_guard`] after construction.
    cancel_guard: Mutex<Option<async_channel::Sender<()>>>,
}

/// An HTTP long-poll connection that implements [`Transport<Async>`].
///
/// Created during handshake and stored in the [`SessionStore`](crate::session::SessionStore).
/// The server's HTTP handlers interact with this connection's channels to
/// bridge HTTP request-response pairs to Subduction's bidirectional protocol.
#[derive(Debug, Clone)]
pub struct HttpLongPollTransport {
    inner: Arc<Inner>,
    // Only application handles own senders. Dropping the last one wakes the driver.
    client_cancel: Option<async_channel::Sender<()>>,
    /// Server-facing receiver: the `/lp/recv` handler drains this.
    outbound_rx: async_channel::Receiver<Outbound>,
}

impl HttpLongPollTransport {
    /// Create a new HTTP long-poll connection for the given peer.
    #[must_use]
    pub fn new(peer_id: PeerId) -> Self {
        Self::with_peer(Some(peer_id))
    }

    pub(crate) fn with_peer(peer_id: Option<PeerId>) -> Self {
        let (inbound_writer, inbound_reader) = async_channel::bounded(INBOUND_CHANNEL_CAPACITY);
        let (outbound_tx, outbound_rx) = async_channel::bounded(OUTBOUND_CHANNEL_CAPACITY);
        let chan_id = NEXT_CHAN_ID.fetch_add(1, Ordering::Relaxed);

        Self {
            inner: Arc::new(Inner {
                chan_id,
                peer_id,
                outbound_tx,
                pending: Mutex::new(None),
                inbound_writer,
                inbound_reader,
                cancel_guard: Mutex::new(None),
            }),
            client_cancel: None,
            outbound_rx,
        }
    }

    pub(crate) fn with_client_cancel(mut self, cancel: async_channel::Sender<()>) -> Self {
        self.client_cancel = Some(cancel);
        self
    }

    /// Store the cancel-channel sender so that background poll/send tasks stay
    /// alive for as long as this connection (and its clones) exist.
    ///
    /// When the connection is closed via [`Self::close`] or all clones are
    /// dropped, the guard is released and the tasks exit.
    pub async fn set_cancel_guard(&self, guard: async_channel::Sender<()>) {
        *self.inner.cancel_guard.lock().await = Some(guard);
    }

    /// Push raw inbound bytes into the connection's channels.
    ///
    /// Called by HTTP handlers (server's `POST /lp/send`) or the client poll
    /// loop when a message arrives from the remote peer.
    ///
    /// All bytes go to the inbound channel for `recv_bytes()`. Response routing
    /// is handled by
    /// [`Subduction::listen`](subduction_core::subduction::Subduction::listen).
    ///
    /// # Errors
    ///
    /// Returns an error if the inbound channel is full or closed.
    pub async fn push_inbound(
        &self,
        bytes: Vec<u8>,
    ) -> Result<(), async_channel::SendError<Vec<u8>>> {
        #[cfg(feature = "metrics")]
        subduction_core::metrics::network_frame("longpoll", "received", bytes.len());
        self.inner.inbound_writer.send(bytes).await
    }

    /// Validate a batch before exposing any frame to the receiver.
    pub(crate) async fn push_body(&self, batch: bool, body: Vec<u8>) -> Result<(), BodyError> {
        if batch {
            for frame in crate::batch::decode(&body).ok_or(BodyError::Malformed)? {
                self.push_inbound(frame.to_vec())
                    .await
                    .map_err(|_| BodyError::Closed)?;
            }
        } else {
            self.push_inbound(body)
                .await
                .map_err(|_| BodyError::Closed)?;
        }
        Ok(())
    }

    /// Pull the next outbound bytes destined for the client (via `POST /lp/recv`).
    ///
    /// Blocks until bytes are available or the channel closes.
    ///
    /// # Errors
    ///
    /// Returns an error if the outbound channel is closed.
    pub async fn pull_outbound(&self) -> Result<Vec<u8>, async_channel::RecvError> {
        self.pull_body(false).await.map(|(_, bytes)| bytes)
    }

    pub(crate) async fn pull_body(
        &self,
        batch: bool,
    ) -> Result<(&'static str, Vec<u8>), async_channel::RecvError> {
        let mut pending = self.inner.pending.lock().await;
        let item = match pending.take() {
            Some(item) => item,
            None => self.outbound_rx.recv().await?,
        };
        let first = self.record_delivery(item);
        if !batch {
            return Ok(("application/octet-stream", first));
        }
        Ok(crate::batch::encode(first, |remaining| {
            let item = self.outbound_rx.try_recv().ok()?;
            if item.bytes.len() > remaining {
                *pending = Some(item);
                return None;
            }
            Some(self.record_delivery(item))
        }))
    }

    #[allow(clippy::unused_self)]
    fn record_delivery(&self, item: Outbound) -> Vec<u8> {
        #[cfg(feature = "metrics")]
        {
            subduction_core::metrics::outbound_queue_dwell(
                "longpoll",
                item.enqueued.elapsed().as_secs_f64(),
                self.outbound_rx.len(),
            );
            subduction_core::metrics::network_frame("longpoll", "sent", item.bytes.len());
        }

        item.bytes
    }

    /// Close the connection's channels and cancel background tasks.
    pub fn close(&self) {
        self.inner.inbound_writer.close();
        self.inner.outbound_tx.close();
        self.outbound_rx.close();
        self.inner.inbound_reader.close();
        // Closing a channel leaves queued frames readable. Discard them on
        // explicit client shutdown, but let a driver deliver its final rejection.
        if let Some(cancel) = &self.client_cancel {
            cancel.close();
            while self.inner.inbound_reader.try_recv().is_ok() {}
            while self.outbound_rx.try_recv().is_ok() {}
        }
        // Clear the cancel guard synchronously (try_lock avoids blocking close).
        if let Some(mut guard) = self.inner.cancel_guard.try_lock() {
            *guard = None;
        }
    }
}

#[future_form(Sendable, Local)]
impl<Async: FutureForm> Transport<Async> for HttpLongPollTransport {
    type SendError = SendError;
    type RecvError = RecvError;
    type DisconnectionError = DisconnectionError;

    fn disconnect(&self) -> Async::Future<'_, Result<(), Self::DisconnectionError>> {
        tracing::info!(peer_id = ?self.inner.peer_id, "HttpLongPoll::disconnect");
        let conn = self.clone();
        Async::from_future(async move {
            conn.close();
            Ok(())
        })
    }

    fn send_bytes(&self, bytes: &[u8]) -> Async::Future<'_, Result<(), Self::SendError>> {
        tracing::debug!(
            bytes = bytes.len(),
            peer = ?self.inner.peer_id,
            "http-lp: sending outbound bytes"
        );

        let item = Outbound::new(bytes.to_vec());
        let tx = self.inner.outbound_tx.clone();
        Async::from_future(async move {
            // Try the fast path first (metrics only) so a full channel —
            // backpressure from a slow/absent poller — is counted before await.
            #[cfg(feature = "metrics")]
            let item = match tx.try_send(item) {
                Ok(()) => return Ok(()),
                Err(async_channel::TrySendError::Closed(_)) => return Err(SendError),
                Err(async_channel::TrySendError::Full(item)) => {
                    subduction_core::metrics::outbound_send_blocked("longpoll");
                    item
                }
            };
            tx.send(item).await.map_err(|_| SendError)?;
            Ok(())
        })
    }

    fn recv_bytes(&self) -> Async::Future<'_, Result<Vec<u8>, Self::RecvError>> {
        let chan = self.inner.inbound_reader.clone();
        tracing::debug!(
            chan_id = self.inner.chan_id,
            peer = ?self.inner.peer_id,
            "waiting on recv"
        );

        Async::from_future(async move {
            let bytes = chan.recv().await.map_err(|_| {
                tracing::debug!("inbound channel closed");
                RecvError
            })?;

            tracing::debug!(bytes = bytes.len(), "recv: inbound bytes");
            Ok(bytes)
        })
    }
}

impl PartialEq for HttpLongPollTransport {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use subduction_core::connection::message::SyncMessage;

    #[tokio::test]
    async fn batch_limit_preserves_order_across_clones_and_legacy_polls() -> testresult::TestResult
    {
        let conn = HttpLongPollTransport::new(PeerId::new([1; 32]));
        let large = vec![3; 1024 * 1024 + 1];
        let exact = vec![1; 1024 * 1024 - 9];
        for frame in [&exact[..], &[2], &large, &[4], &[5]] {
            Transport::<Sendable>::send_bytes(&conn, frame).await?;
        }
        let (kind, body) = conn.pull_body(true).await?;
        assert_eq!(kind, crate::batch::MEDIA_TYPE);
        assert_eq!(body.len(), 1024 * 1024);
        assert_eq!(crate::batch::decode(&body), Some(vec![&exact[..], &[2]]));
        assert_eq!(
            conn.pull_body(true).await?,
            ("application/octet-stream", large.clone())
        );
        assert_eq!(conn.pull_body(false).await?.1, [4]);

        // The next large frame is too big to join [5]. It must stay at
        // the head even if the next request doesn't opt into batching.
        Transport::<Sendable>::send_bytes(&conn, &large).await?;
        Transport::<Sendable>::send_bytes(&conn, &[6]).await?;
        assert_eq!(conn.pull_body(true).await?.1, [5]);
        assert_eq!(conn.clone().pull_outbound().await?, large);
        assert_eq!(conn.pull_body(true).await?.1, [6]);
        Ok(())
    }

    #[tokio::test]
    async fn peer_id_preserved() {
        let peer_id = PeerId::new([1u8; 32]);
        let conn = HttpLongPollTransport::new(peer_id);

        assert_eq!(conn.inner.peer_id, Some(peer_id));
    }

    #[tokio::test]
    async fn push_inbound_and_recv() {
        use sedimentree_core::id::SedimentreeId;
        use subduction_core::{
            connection::{Connection, message::RemoveSubscriptions},
            transport::message::MessageTransport,
        };

        let peer_id = PeerId::new([2u8; 32]);
        let conn = HttpLongPollTransport::new(peer_id);

        let msg = SyncMessage::RemoveSubscriptions(RemoveSubscriptions {
            ids: alloc::vec![SedimentreeId::from_bytes([0u8; 32])],
        });

        conn.push_inbound(msg.encode()).await.expect("push ok");
        let mt = MessageTransport::new(conn);
        let received = Connection::<Sendable, SyncMessage>::recv(&mt)
            .await
            .expect("recv ok");

        assert!(matches!(received, SyncMessage::RemoveSubscriptions(_)));
    }

    #[tokio::test]
    async fn send_and_pull_outbound() {
        use sedimentree_core::id::SedimentreeId;
        use subduction_core::{
            connection::{Connection, message::RemoveSubscriptions},
            transport::message::MessageTransport,
        };

        let peer_id = PeerId::new([3u8; 32]);
        let conn = HttpLongPollTransport::new(peer_id);

        let msg = SyncMessage::RemoveSubscriptions(RemoveSubscriptions {
            ids: alloc::vec![SedimentreeId::from_bytes([0u8; 32])],
        });

        let mt = MessageTransport::new(conn.clone());
        Connection::<Sendable, SyncMessage>::send(&mt, &msg)
            .await
            .expect("send ok");
        let pulled = conn.pull_outbound().await.expect("pull ok");
        let decoded = SyncMessage::try_decode(&pulled).expect("decode ok");

        assert!(matches!(decoded, SyncMessage::RemoveSubscriptions(_)));
    }
}
