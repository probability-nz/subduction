//! Generic HTTP long-poll client.
//!
//! Connects to a Subduction server via HTTP long-poll, performing the
//! Ed25519 handshake and returning background task futures for send and recv.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────┐
//! │                  HttpLongPollClient                      │
//! │                                                          │
//! │  Connection::send(msg) ──► outbound_tx ──► sender_task   │
//! │                                    POST /lp/send ──────► │
//! │                                                          │
//! │  Connection::recv() ◄── inbound_reader ◄── poll_task     │
//! │                                    POST /lp/recv ◄────── │
//! │                                                          │
//! │  HttpLongPollTransport handles channel routing,          │
//! │  pending map, and request ID generation.                 │
//! └──────────────────────────────────────────────────────────┘
//! ```
//!
//! The client returns background futures rather than spawning them, leaving
//! the caller to decide how to run them (e.g., `tokio::spawn`, `spawn_local`).

use alloc::{format, string::String, vec::Vec};
use core::time::Duration;

use future_form::{FutureForm, Local, Sendable, future_form};
use futures::{
    future::{Either, select},
    pin_mut,
};
use subduction_core::{
    handshake::{self, HandshakeMessage, audience::Audience},
    peer::id::PeerId,
    timestamp::TimestampSeconds,
};
use subduction_crypto::{nonce::Nonce, signer::Signer};

use crate::{
    SESSION_ID_HEADER, error::ClientError, http_client::HttpClient, session::SessionId,
    transport::HttpLongPollTransport,
};

/// Result of a successful connection, containing the authenticated connection
/// and background task futures that the caller must spawn.
pub struct ConnectResult<Async: FutureForm> {
    /// The authenticated connection, ready for registration with Subduction.
    pub authenticated: subduction_core::authenticated::Authenticated<HttpLongPollTransport, Async>,

    /// The session ID assigned by the server.
    pub session_id: SessionId,

    /// Background recv-polling task. Must be spawned to drive inbound messages.
    pub poll_task: Async::Future<'static, ()>,

    /// Background send task. Must be spawned to drive outbound messages.
    pub send_task: Async::Future<'static, ()>,
}

impl<Async: FutureForm> core::fmt::Debug for ConnectResult<Async> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectResult")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// An HTTP long-poll client that connects to a Subduction server.
///
/// After connecting, spawn the returned [`ConnectResult::poll_task`] and
/// [`ConnectResult::send_task`] futures to drive the connection.
///
/// # Type Parameters
///
/// - `H`: The HTTP client implementation
#[derive(Debug, Clone)]
pub struct HttpLongPollClient<H> {
    base_url: String,
    http: H,
}

impl<H> HttpLongPollClient<H> {
    /// Create a new HTTP long-poll client.
    ///
    /// - `base_url`: The server's base URL, e.g., `http://localhost:8080`.
    /// - `http`: The HTTP client implementation.
    #[must_use]
    pub fn new(base_url: &str, http: H) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
        }
    }
}

// ---------------------------------------------------------------------------
// Connect trait + future_form impl
// ---------------------------------------------------------------------------

/// Connect to a Subduction server via HTTP long-poll.
///
/// This trait is implemented for [`HttpLongPollClient`] via
/// [`#[future_form]`](future_form::future_form), generating concrete impls
/// for both [`Sendable`](future_form::Sendable) and [`Local`](future_form::Local).
///
/// Prefer the convenience methods [`HttpLongPollClient::connect`] and
/// [`HttpLongPollClient::connect_discover`] over calling this trait directly.
pub trait Connect<Async: FutureForm, Sign: Signer<Async>> {
    /// Connect with a specific [`Audience`] (known peer ID or service discovery).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the handshake or connection setup fails.
    #[allow(clippy::type_complexity)]
    fn connect_with_audience<'a>(
        &'a self,
        signer: &'a Sign,
        audience: Audience,
        now: TimestampSeconds,
        nonce: Nonce,
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>>;
}

#[future_form(Sendable where H: Send + Sync, Sign: Sync, H::Error: Send, Local)]
impl<Async: FutureForm, Sign: Signer<Async>, H: HttpClient<Async> + 'static> Connect<Async, Sign>
    for HttpLongPollClient<H>
{
    fn connect_with_audience<'a>(
        &'a self,
        signer: &'a Sign,
        audience: Audience,
        now: TimestampSeconds,
        nonce: Nonce,
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>> {
        let http = self.http.clone();
        let base_url = self.base_url.clone();

        Async::from_future(async move {
            let mut client_handshake = ClientHttpHandshake::<Async, H> {
                http: http.clone(),
                base_url: base_url.clone(),
                session_id: None,
                batch_uploads: false,
                response_bytes: None,
                _k: core::marker::PhantomData,
            };

            #[allow(clippy::expect_used)]
            let (authenticated, session_id) = handshake::initiate::<Async, _, _, _, _>(
                &mut client_handshake,
                |handshake, peer_id| {
                    let session_id = handshake
                        .session_id
                        .expect("session_id set during handshake send");

                    (HttpLongPollTransport::new(peer_id), session_id)
                },
                signer,
                audience,
                now,
                nonce,
            )
            .await
            .map_err(|e| ClientError::Authentication(e.to_string()))?;

            let conn = authenticated.inner().clone();

            let (cancel_tx, cancel_rx) = async_channel::bounded::<()>(1);
            let send_cancel_rx = cancel_rx.clone();

            conn.set_cancel_guard(cancel_tx).await;

            let poll_url = format!("{base_url}/lp/recv");
            let poll_http = http.clone();
            let poll_conn = conn.clone();

            let poll_task = Async::from_future(async move {
                poll_loop::<Async, H>(poll_http, poll_url, session_id, poll_conn, cancel_rx).await;
            });

            let send_url = format!("{base_url}/lp/send");
            let send_http = http;
            let send_conn = conn;

            let send_task = Async::from_future(async move {
                send_loop::<Async, H>(
                    send_http,
                    send_url,
                    session_id,
                    send_conn,
                    send_cancel_rx,
                    if client_handshake.batch_uploads {
                        UploadMode::Batch
                    } else {
                        UploadMode::Legacy
                    },
                )
                .await;
            });

            Ok(ConnectResult {
                authenticated,
                session_id,
                poll_task,
                send_task,
            })
        })
    }
}

impl<H> HttpLongPollClient<H> {
    /// Open a transport for a local dialer that performs its own authentication.
    /// Drive the returned future until the transport disconnects. The dialer's
    /// first frame is the challenge, and its first reply is the HTTP response.
    pub fn open_transport(self) -> (HttpLongPollTransport, impl Future<Output = ()>)
    where
        H: HttpClient<Local> + 'static,
    {
        let conn = HttpLongPollTransport::with_peer(None);
        let (tx, cancel) = async_channel::bounded(1);
        // Guard the driver before constructing the future so dropping it
        // closes the queues even if the executor never polls it.
        let driver = scopeguard::guard(conn.clone(), |wire| wire.close());
        let conn = conn.with_client_cancel(tx);
        let task = async move {
            let wire = &*driver;
            let base = self.base_url;
            let http = self.http;
            let setup = async {
                let challenge = wire.pull_outbound().await.ok()?;
                let response = http
                    .post(
                        &format!("{base}/lp/handshake"),
                        &[("content-type", "application/octet-stream")],
                        challenge,
                    )
                    .await
                    .ok()?;
                let id = match response.status {
                    200 => Some(SessionId::from_hex(response.header(SESSION_ID_HEADER)?)?),
                    401 => None, // The dialer interprets the signed rejection.
                    _ => return None,
                };
                let mode = if response.supports_batch_uploads() {
                    UploadMode::Batch
                } else {
                    UploadMode::Single
                };
                wire.push_inbound(response.body).await.ok()?;
                id.map(|id| (id, mode))
            };
            let Either::Right((Some((id, mode)), _)) =
                select(core::pin::pin!(cancel.recv()), core::pin::pin!(setup)).await
            else {
                return;
            };
            // Stop both directions together. A failed POST may already have
            // delivered its frame, so let the dialer reconnect instead of retrying.
            {
                let poll = poll_loop::<Local, H>(
                    http.clone(),
                    format!("{base}/lp/recv"),
                    id,
                    wire.clone(),
                    cancel.clone(),
                );
                let send = send_loop::<Local, H>(
                    http.clone(),
                    format!("{base}/lp/send"),
                    id,
                    wire.clone(),
                    cancel.clone(),
                    mode,
                );
                pin_mut!(poll, send);
                let _result = select(core::pin::pin!(cancel.recv()), select(poll, send)).await;
            }
            wire.close();
            let disconnect = http.post(
                &format!("{base}/lp/disconnect"),
                &[(SESSION_ID_HEADER, &id.to_hex())],
                Vec::new(),
            );
            let _result = select(
                disconnect,
                futures_timer::Delay::new(Duration::from_secs(1)),
            )
            .await;
        };
        (conn, task)
    }

    /// Connect to the server with a known peer ID.
    ///
    /// The [`FutureForm`] variant `Async` is inferred from the HTTP client `H`:
    /// [`Sendable`](future_form::Sendable) for native clients,
    /// [`Local`](future_form::Local) for browser `fetch()`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the handshake or connection setup fails.
    pub fn connect<'a, Async: FutureForm, Sign: Signer<Async>>(
        &'a self,
        signer: &'a Sign,
        expected_peer_id: PeerId,
        now: TimestampSeconds,
        nonce: Nonce,
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>>
    where
        Self: Connect<Async, Sign>,
    {
        Connect::<Async, Sign>::connect_with_audience(
            self,
            signer,
            Audience::known(expected_peer_id),
            now,
            nonce,
        )
    }

    /// Connect to the server using service discovery.
    ///
    /// The [`FutureForm`] variant `Async` is inferred from the HTTP client `H`:
    /// [`Sendable`](future_form::Sendable) for native clients,
    /// [`Local`](future_form::Local) for browser `fetch()`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the handshake or connection setup fails.
    pub fn connect_discover<'a, Async: FutureForm, Sign: Signer<Async>>(
        &'a self,
        signer: &'a Sign,
        service_name: &str,
        now: TimestampSeconds,
        nonce: Nonce,
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>>
    where
        Self: Connect<Async, Sign>,
    {
        Connect::<Async, Sign>::connect_with_audience(
            self,
            signer,
            Audience::discover(service_name.as_bytes()),
            now,
            nonce,
        )
    }
}

// ---------------------------------------------------------------------------
// Background tasks (single generic implementation)
// ---------------------------------------------------------------------------

/// Consecutive poll failures (transport errors or unexpected statuses)
/// tolerated before the poll loop concludes the peer is gone, closes the
/// connection, and exits.
///
/// Closing the transport surfaces a benign disconnect to
/// [`Subduction`](subduction_core::subduction::Subduction)'s listen loop —
/// which in turn cancels any in-flight roundtrip calls via
/// [`Multiplexer::cancel_all_pending`](subduction_core::multiplexer::Multiplexer::cancel_all_pending).
/// Without this, a long-poll client whose server has died (but whose
/// `POST /lp/recv` keeps erroring) would re-poll forever and a blocking
/// `sync_with_peer` would rely solely on its caller-side deadline. This
/// gives the transport its own eventual-disconnect guarantee, matching
/// WebSocket keepalive and Iroh/QUIC idle timeouts.
const MAX_CONSECUTIVE_POLL_FAILURES: u32 = 5;

/// Backoff between failed poll attempts.
const POLL_FAILURE_BACKOFF: Duration = Duration::from_secs(1);

/// Background task that continuously polls `POST /lp/recv` and pushes
/// raw bytes into the connection's inbound channel.
///
/// Exits (closing the transport) when cancelled, when the server reports
/// the session is gone (`410`) or unknown (`404`, after a server restart),
/// or after
/// [`MAX_CONSECUTIVE_POLL_FAILURES`] consecutive failures.
async fn poll_loop<Async: FutureForm, H: HttpClient<Async>>(
    http: H,
    url: String,
    session_id: SessionId,
    conn: HttpLongPollTransport,
    cancel: async_channel::Receiver<()>,
) {
    let mut consecutive_failures: u32 = 0;
    let session = session_id.to_hex();
    let accept = if H::PRESERVES_CONTENT_TYPE {
        format!("{}, application/octet-stream", crate::batch::MEDIA_TYPE)
    } else {
        String::from("application/octet-stream")
    };
    let headers = [
        (SESSION_ID_HEADER, session.as_str()),
        ("accept", accept.as_str()),
    ];
    loop {
        let recv_fut = http.post(&url, &headers, Vec::new());

        let cancel_fut = cancel.recv();
        pin_mut!(recv_fut, cancel_fut);

        match select(recv_fut, cancel_fut).await {
            Either::Right(_) => {
                tracing::debug!("recv poll loop cancelled");
                break;
            }
            Either::Left((result, _)) => match result {
                Ok(resp) => match resp.status {
                    200 => {
                        consecutive_failures = 0;
                        let batch = resp
                            .header("content-type")
                            .is_some_and(crate::batch::is_batch);
                        if let Err(error) = conn.push_body(batch, resp.body).await {
                            tracing::error!(?error, "failed to receive long-poll body");
                            conn.close();
                            break;
                        }
                    }
                    204 => {
                        // Poll timeout — a healthy idle cycle. Re-poll.
                        consecutive_failures = 0;
                    }
                    410 => {
                        tracing::info!("session closed by server (410 Gone)");
                        conn.close();
                        break;
                    }
                    404 => {
                        // The server no longer knows the session (it
                        // restarted, or evicted it); retrying cannot succeed.
                        tracing::info!("session unknown to server (404 Not Found)");
                        conn.close();
                        break;
                    }
                    status => {
                        tracing::error!(status = status, "unexpected recv status");
                        consecutive_failures += 1;
                        if consecutive_failures >= MAX_CONSECUTIVE_POLL_FAILURES {
                            tracing::warn!(
                                count = consecutive_failures,
                                status = status,
                                "long-poll recv failed repeatedly; closing connection"
                            );
                            conn.close();
                            break;
                        }
                        futures_timer::Delay::new(POLL_FAILURE_BACKOFF).await;
                    }
                },
                Err(e) => {
                    tracing::error!(error = %e, "recv request error");
                    consecutive_failures += 1;
                    if consecutive_failures >= MAX_CONSECUTIVE_POLL_FAILURES {
                        tracing::warn!(
                            count = consecutive_failures,
                            "long-poll recv errored repeatedly; closing connection"
                        );
                        conn.close();
                        break;
                    }
                    futures_timer::Delay::new(POLL_FAILURE_BACKOFF).await;
                }
            },
        }
    }
}

enum UploadMode {
    /// Original connect API keeps sending after errors on older servers.
    Legacy,
    Single,
    Batch,
}

/// Background task that drains the connection's outbound channel and sends
/// queued frames via `POST /lp/send`.
async fn send_loop<Async: FutureForm, H: HttpClient<Async>>(
    http: H,
    url: String,
    session_id: SessionId,
    conn: HttpLongPollTransport,
    cancel: async_channel::Receiver<()>,
    mode: UploadMode,
) {
    let session = session_id.to_hex();
    loop {
        let upload = async {
            let (kind, bytes) = conn
                .pull_body(matches!(mode, UploadMode::Batch))
                .await
                .ok()?;
            Some(
                http.post(
                    &url,
                    &[(SESSION_ID_HEADER, &session), ("content-type", kind)],
                    bytes,
                )
                .await,
            )
        };
        // Cancellation also interrupts a pending POST and wins over buffered frames.
        let Either::Right((Some(result), _)) =
            select(core::pin::pin!(cancel.recv()), core::pin::pin!(upload)).await
        else {
            break;
        };
        match result {
            Ok(resp) if (200..300).contains(&resp.status) => continue,
            Ok(resp) => tracing::error!(status = resp.status, "send returned error status"),
            Err(e) => tracing::error!(error = %e, "send request error"),
        }
        // After an ambiguous upload failure, later frames could skip a whole batch.
        if !matches!(mode, UploadMode::Legacy) {
            conn.close();
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Handshake adapter (single generic implementation)
// ---------------------------------------------------------------------------

/// Client-side handshake adapter for HTTP.
///
/// In the `initiate` flow:
/// 1. `send(challenge_bytes)` — POSTs to `/lp/handshake`, captures response + session ID
/// 2. `recv()` — returns the response bytes captured during `send()`
///
/// This maps the streaming `Handshake` interface to a single HTTP round-trip.
struct ClientHttpHandshake<Async: FutureForm, H: HttpClient<Async>> {
    http: H,
    base_url: String,
    session_id: Option<SessionId>,
    batch_uploads: bool,
    response_bytes: Option<Vec<u8>>,
    _k: core::marker::PhantomData<Async>,
}

#[future_form(Sendable where H: Send, Local)]
impl<Async: FutureForm, H: HttpClient<Async>> handshake::Handshake<Async>
    for &mut ClientHttpHandshake<Async, H>
{
    type Error = ClientError;

    fn send(&mut self, bytes: Vec<u8>) -> Async::Future<'_, Result<(), Self::Error>> {
        let url = format!("{}/lp/handshake", self.base_url);
        let http = self.http.clone();

        Async::from_future(async move {
            let resp = http
                .post(&url, &[("content-type", "application/octet-stream")], bytes)
                .await
                .map_err(|e| ClientError::Request(e.to_string()))?;

            if let Some(sid_str) = resp.header(SESSION_ID_HEADER) {
                self.session_id = SessionId::from_hex(sid_str);
            }

            if resp.status == 401 {
                return Err(ClientError::HandshakeRejected {
                    reason: match HandshakeMessage::try_decode(&resp.body) {
                        Ok(HandshakeMessage::Rejection(r)) => {
                            format!("{:?}", r.reason)
                        }
                        _ => String::from_utf8_lossy(&resp.body).into_owned(),
                    },
                });
            }

            if resp.status != 200 {
                return Err(ClientError::UnexpectedStatus {
                    status: resp.status,
                    body: String::from_utf8_lossy(&resp.body).into_owned(),
                });
            }

            self.batch_uploads = resp.supports_batch_uploads();
            self.response_bytes = Some(resp.body);
            Ok(())
        })
    }

    fn recv(&mut self) -> Async::Future<'_, Result<Vec<u8>, Self::Error>> {
        let bytes = self.response_bytes.take();
        Async::from_future(async move {
            bytes.ok_or_else(|| {
                ClientError::HandshakeDecode(
                    "no response bytes available (send not called?)".into(),
                )
            })
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod poll_loop_tests {
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use future_form::Sendable;
    use subduction_crypto::entropy::Random;

    use super::*;
    use crate::{http_client::HttpResponse, session::SessionId, transport::HttpLongPollTransport};

    /// An `HttpClient` whose `POST /lp/recv` always fails, counting calls.
    #[derive(Clone, Default)]
    struct AlwaysFailHttp {
        calls: Arc<AtomicU32>,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("mock http failure")]
    struct MockHttpError;

    #[tokio::test]
    async fn managed_driver_stops_when_the_last_handle_is_dropped() {
        let client = HttpLongPollClient::new("http://example.invalid", AlwaysFailHttp::default());
        let (wire, driver) = client.open_transport();
        let last = wire.clone();
        pin_mut!(driver);
        drop(wire);
        assert!(futures::poll!(&mut driver).is_pending());
        drop(last);
        assert!(futures::poll!(&mut driver).is_ready());
    }

    #[tokio::test]
    async fn dropping_an_unstarted_driver_closes_the_wire() {
        use subduction_core::transport::Transport;
        let client = HttpLongPollClient::new("http://example.invalid", AlwaysFailHttp::default());
        let (wire, driver) = client.open_transport();
        drop(driver);
        assert!(Transport::<Local>::send_bytes(&wire, &[1]).await.is_err());
    }

    #[future_form(Sendable, Local)]
    impl<Async: FutureForm> HttpClient<Async> for AlwaysFailHttp {
        type Error = MockHttpError;

        fn post(
            &self,
            _url: &str,
            _headers: &[(&str, &str)],
            _body: Vec<u8>,
        ) -> Async::Future<'_, Result<HttpResponse, Self::Error>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Async::from_future(async { Err(MockHttpError) })
        }
    }

    #[tokio::test]
    async fn close_cancels_pending_upload_and_leaves_next_frame_queued() {
        use subduction_core::transport::Transport;

        #[derive(Clone)]
        struct Stalled;
        impl HttpClient<Sendable> for Stalled {
            type Error = MockHttpError;

            fn post(
                &self,
                _: &str,
                _: &[(&str, &str)],
                _: Vec<u8>,
            ) -> <Sendable as FutureForm>::Future<'_, Result<HttpResponse, Self::Error>>
            {
                Box::pin(core::future::pending())
            }
        }

        let conn = HttpLongPollTransport::new(PeerId::new([3; 32]));
        let (tx, rx) = async_channel::bounded(1);
        conn.set_cancel_guard(tx).await;
        let task = send_loop::<Sendable, _>(
            Stalled,
            String::new(),
            SessionId::random(),
            conn.clone(),
            rx,
            UploadMode::Batch,
        );
        pin_mut!(task);
        Transport::<Sendable>::send_bytes(&conn, &[1])
            .await
            .expect("queue");
        assert!(futures::poll!(&mut task).is_pending());
        Transport::<Sendable>::send_bytes(&conn, &[2])
            .await
            .expect("queue");
        conn.close();
        assert!(futures::poll!(&mut task).is_ready());
        assert_eq!(conn.pull_outbound().await.expect("queued frame"), [2]);
    }

    /// After `MAX_CONSECUTIVE_POLL_FAILURES` consecutive recv failures, the
    /// poll loop closes the transport and exits — giving the long-poll
    /// transport its own eventual-disconnect guarantee so a parked
    /// `recv_bytes` (and thus the Subduction listen loop) is notified.
    ///
    /// Runs in ~real time: `MAX_CONSECUTIVE_POLL_FAILURES - 1` backoffs of
    /// `POLL_FAILURE_BACKOFF` (the final failure closes without backing off).
    #[tokio::test]
    async fn poll_loop_closes_transport_after_sustained_failures() {
        let peer_id = PeerId::new([3u8; 32]);
        let conn = HttpLongPollTransport::new(peer_id);
        let calls = Arc::new(AtomicU32::new(0));
        let http = AlwaysFailHttp {
            calls: calls.clone(),
        };
        let (_cancel_tx, cancel_rx) = async_channel::bounded::<()>(1);

        poll_loop::<Sendable, AlwaysFailHttp>(
            http,
            "http://example.invalid/lp/recv".into(),
            SessionId::random(),
            conn.clone(),
            cancel_rx,
        )
        .await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            MAX_CONSECUTIVE_POLL_FAILURES,
            "loop must stop after exactly the failure threshold"
        );

        // The transport is closed: a recv now errors (channel closed) rather
        // than parking forever.
        let recv =
            <HttpLongPollTransport as subduction_core::transport::Transport<Sendable>>::recv_bytes(
                &conn,
            )
            .await;
        assert!(
            recv.is_err(),
            "transport must be closed after the poll loop gives up"
        );
    }

    /// An `HttpClient` whose `POST /lp/recv` always answers `status`,
    /// counting calls.
    #[derive(Clone)]
    struct FixedStatusHttp {
        status: u16,
        calls: Arc<AtomicU32>,
    }

    impl HttpClient<Sendable> for FixedStatusHttp {
        type Error = MockHttpError;

        fn post(
            &self,
            _url: &str,
            _headers: &[(&str, &str)],
            _body: Vec<u8>,
        ) -> <Sendable as FutureForm>::Future<'_, Result<HttpResponse, Self::Error>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let status = self.status;
            Box::pin(async move {
                Ok(HttpResponse {
                    status,
                    body: Vec::new(),
                    headers: Vec::new(),
                })
            })
        }
    }

    /// A session the server has ended (`410`) or no longer knows (`404`,
    /// say after a restart) closes the transport on the first answer,
    /// without retrying.
    #[tokio::test]
    async fn poll_loop_closes_at_once_when_the_session_is_gone() {
        for status in [404, 410] {
            let conn = HttpLongPollTransport::new(PeerId::new([4u8; 32]));
            let calls = Arc::new(AtomicU32::new(0));
            let http = FixedStatusHttp {
                status,
                calls: calls.clone(),
            };
            let (_cancel_tx, cancel_rx) = async_channel::bounded::<()>(1);

            poll_loop::<Sendable, FixedStatusHttp>(
                http,
                "http://example.invalid/lp/recv".into(),
                SessionId::random(),
                conn.clone(),
                cancel_rx,
            )
            .await;

            assert_eq!(calls.load(Ordering::SeqCst), 1, "{status}: no retry");
            let recv = <HttpLongPollTransport as subduction_core::transport::Transport<
                Sendable,
            >>::recv_bytes(&conn)
            .await;
            assert!(recv.is_err(), "{status}: transport closed");
        }
    }
}
