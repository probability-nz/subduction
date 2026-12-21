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
use futures::{future::select, pin_mut};
use subduction_core::{
    authenticated::Authenticated,
    handshake::{self, HandshakeMessage, audience::Audience},
    peer::id::PeerId,
    spawn::Spawn,
    timestamp::TimestampSeconds,
};
use subduction_crypto::{nonce::Nonce, signer::Signer};

use crate::{
    SESSION_ID_HEADER,
    error::ClientError,
    http_client::{HttpClient, HttpResponse},
    session::SessionId,
    transport::HttpLongPollTransport,
};

/// A successful handshake. Call [`Self::start`] to drive the connection.
#[must_use = "call start or spawn both poll_task and send_task to drive the connection"]
pub struct ConnectResult<Async: FutureForm> {
    /// The authenticated connection, ready for registration with Subduction.
    pub authenticated: Authenticated<HttpLongPollTransport, Async>,

    /// The session ID assigned by the server.
    pub session_id: SessionId,

    /// Background recv-polling task. Must be spawned to drive inbound messages.
    pub poll_task: Async::Future<'static, ()>,

    /// Background send task. Must be spawned to drive outbound messages.
    pub send_task: Async::Future<'static, ()>,
}

impl<Async: FutureForm> ConnectResult<Async> {
    /// Start both background tasks and return the connection and session ID.
    /// Closing the transport or dropping its last application handle stops
    /// both tasks. To manage the tasks yourself,
    /// spawn [`Self::poll_task`] and [`Self::send_task`] directly.
    pub fn start(
        self,
        spawner: &impl Spawn<Async>,
    ) -> (Authenticated<HttpLongPollTransport, Async>, SessionId) {
        spawner.spawn(self.poll_task);
        spawner.spawn(self.send_task);
        (self.authenticated, self.session_id)
    }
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
/// After connecting, call [`ConnectResult::start`] with your runtime's spawner.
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
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>> {
        let http = self.http.clone();
        let base_url = self.base_url.clone();

        Async::from_future(async move {
            let nonce = Nonce::random();
            let mut client_handshake = ClientHttpHandshake::<Async, H> {
                http: http.clone(),
                base_url: base_url.clone(),
                session_id: None,
                batch_send: false,
                response_bytes: None,
                _k: core::marker::PhantomData,
            };

            let (authenticated, session_id) = handshake::initiate::<Async, _, _, _, _>(
                &mut client_handshake,
                |handshake, peer_id| (HttpLongPollTransport::new(peer_id), handshake.session_id),
                signer,
                audience,
                now,
                nonce,
            )
            .await
            .map_err(|e| ClientError::Authentication(e.to_string()))?;

            let session_id = session_id.ok_or_else(|| {
                ClientError::HandshakeDecode("missing or invalid X-Session-Id".into())
            })?;
            let conn = authenticated.inner().clone();

            let (cancel_tx, cancel_rx) = async_channel::bounded::<()>(1);
            let send_cancel_rx = cancel_rx.clone();

            conn.set_cancel_guard(cancel_tx).await;
            let authenticated =
                authenticated.map(|client| client.with_client_lifetime(cancel_rx.clone()));

            let poll_url = format!("{base_url}/lp/recv");
            let poll_http = http.clone();
            let poll_conn = conn.clone();

            let poll_task = Async::from_future(async move {
                poll_loop::<Async, H>(poll_http, poll_url, session_id, poll_conn, cancel_rx).await;
            });

            let send_url = format!("{base_url}/lp/send");
            let send_http = http;
            let send_conn = conn;
            let batch_send = client_handshake.batch_send;
            tracing::debug!(
                upload_batching = batch_send,
                accepts_receive_batches = H::PRESERVES_CONTENT_TYPE,
                "long-poll handshake complete"
            );

            let send_task = Async::from_future(async move {
                send_loop::<Async, H>(
                    send_http,
                    send_url,
                    session_id,
                    send_conn,
                    send_cancel_rx,
                    batch_send,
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
    /// Open a byte transport for a local dialer that owns authentication.
    /// The first outbound frame is its challenge. Deliver the HTTP reply
    /// before polling so no application frame can overtake it.
    /// Drive the returned future until the transport disconnects.
    pub async fn open_transport(self) -> (HttpLongPollTransport, impl Future<Output = ()>)
    where
        H: HttpClient<Local> + 'static,
    {
        let conn = HttpLongPollTransport::with_peer(None);
        let (tx, cancel) = async_channel::bounded(1);
        conn.set_cancel_guard(tx).await;
        let driver = scopeguard::guard(conn.clone(), |wire| wire.close());
        let conn = conn.with_client_lifetime(cancel.clone());
        let task = async move {
            let wire = &*driver;
            let setup = async {
                let challenge = wire.pull_outbound().await.ok()?;
                let response =
                    post_challenge::<Local, H>(self.http.clone(), &self.base_url, challenge)
                        .await
                        .ok()?;
                // A rejection is a protocol frame too. Let the dialer interpret it.
                if response.status == 401 {
                    wire.push_inbound(response.body).await.ok()?;
                    return None;
                }
                let (id, batch) = session_headers(&response).ok()?;
                let session = (id?, batch);
                wire.push_inbound(response.body).await.ok()?;
                Some(session)
            };
            let futures::future::Either::Right((Some((id, batch)), _)) =
                select(core::pin::pin!(cancel.recv()), core::pin::pin!(setup)).await
            else {
                return;
            };
            let base = self.base_url;
            futures::join!(
                poll_loop::<Local, H>(
                    self.http.clone(),
                    format!("{base}/lp/recv"),
                    id,
                    wire.clone(),
                    cancel.clone()
                ),
                send_loop::<Local, H>(
                    self.http.clone(),
                    format!("{base}/lp/send"),
                    id,
                    wire.clone(),
                    cancel.clone(),
                    batch
                )
            );
            let disconnect = self.http.post(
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
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>>
    where
        Self: Connect<Async, Sign>,
    {
        Connect::<Async, Sign>::connect_with_audience(
            self,
            signer,
            Audience::known(expected_peer_id),
            now,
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
    ) -> Async::Future<'a, Result<ConnectResult<Async>, ClientError>>
    where
        Self: Connect<Async, Sign>,
    {
        Connect::<Async, Sign>::connect_with_audience(
            self,
            signer,
            Audience::discover(service_name.as_bytes()),
            now,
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
    let poll = async {
        let session = session_id.to_hex();
        let mut failures = 0;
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
            match http.post(&url, &headers, Vec::new()).await {
                Ok(resp) if matches!(resp.status, 200 | 204) => {
                    if resp.status == 200 && !deliver_response(&conn, resp).await {
                        break;
                    }
                    failures = 0;
                    continue;
                }
                Ok(resp) if matches!(resp.status, 404 | 410) => break,
                Ok(resp) => tracing::error!(status = resp.status, "unexpected recv status"),
                Err(e) => tracing::error!(error = %e, "recv request error"),
            }
            failures += 1;
            if failures >= MAX_CONSECUTIVE_POLL_FAILURES {
                break;
            }
            futures_timer::Delay::new(POLL_FAILURE_BACKOFF).await;
        }
        conn.close();
    };
    let cancelled = cancel.recv();
    pin_mut!(cancelled, poll);
    let _ = select(cancelled, poll).await;
}

async fn deliver_response(
    conn: &HttpLongPollTransport,
    resp: crate::http_client::HttpResponse,
) -> bool {
    if !resp
        .header("content-type")
        .is_some_and(crate::batch::is_batch)
    {
        return conn.push_inbound(resp.body).await.is_ok();
    }
    let Some(frames) = crate::batch::decode(&resp.body) else {
        tracing::error!("invalid long-poll batch");
        return false;
    };
    for frame in frames {
        if conn.push_inbound(frame.to_vec()).await.is_err() {
            return false;
        }
    }
    true
}

/// Background task that drains the connection's outbound channel and sends
/// queued frames via `POST /lp/send`.
async fn send_loop<Async: FutureForm, H: HttpClient<Async>>(
    http: H,
    url: String,
    session_id: SessionId,
    conn: HttpLongPollTransport,
    cancel: async_channel::Receiver<()>,
    batch_send: bool,
) {
    let send = async {
        let session = session_id.to_hex();
        while let Ok((kind, bytes)) = conn.pull_body(batch_send).await {
            let response = http
                .post(
                    &url,
                    &[(SESSION_ID_HEADER, &session), ("content-type", kind)],
                    bytes,
                )
                .await;
            match response {
                Ok(resp) if (200..300).contains(&resp.status) => continue,
                Ok(resp) if matches!(resp.status, 404 | 410) => {}
                Ok(resp) => tracing::error!(status = resp.status, "send returned error status"),
                Err(e) => tracing::error!(error = %e, "send request error"),
            }
            // The server may already have accepted some or all frames. Let
            // the caller reconnect and resync instead of replaying the POST.
            conn.close();
            break;
        }
    };
    // Cancellation must also drop a pending POST when the poll loop closes.
    let cancelled = cancel.recv();
    pin_mut!(cancelled, send);
    let _ = select(cancelled, send).await;
}

// ---------------------------------------------------------------------------
// Handshake adapter (single generic implementation)
// ---------------------------------------------------------------------------

async fn post_challenge<A: FutureForm, H: HttpClient<A>>(
    http: H,
    base: &str,
    bytes: Vec<u8>,
) -> Result<HttpResponse, ClientError> {
    http.post(
        &format!("{base}/lp/handshake"),
        &[("content-type", "application/octet-stream")],
        bytes,
    )
    .await
    .map_err(|e| ClientError::Request(e.to_string()))
}

fn session_headers(resp: &HttpResponse) -> Result<(Option<SessionId>, bool), ClientError> {
    if resp.status != 200 {
        return Err(ClientError::UnexpectedStatus {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    let id = resp.header(SESSION_ID_HEADER).and_then(SessionId::from_hex);
    let batch = resp
        .header(crate::SEND_BATCH_HEADER)
        .is_some_and(crate::batch::is_batch);
    Ok((id, batch))
}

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
    batch_send: bool,
    response_bytes: Option<Vec<u8>>,
    _k: core::marker::PhantomData<Async>,
}

#[future_form(Sendable where H: Send, Local)]
impl<Async: FutureForm, H: HttpClient<Async>> handshake::Handshake<Async>
    for &mut ClientHttpHandshake<Async, H>
{
    type Error = ClientError;

    fn send(&mut self, bytes: Vec<u8>) -> Async::Future<'_, Result<(), Self::Error>> {
        Async::from_future(async move {
            let resp = post_challenge::<Async, H>(self.http.clone(), &self.base_url, bytes).await?;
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

            let (id, batch) = session_headers(&resp)?;
            self.session_id = id;
            self.batch_send = batch;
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
        let (wire, driver) = client.open_transport().await;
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
        let (wire, driver) = client.open_transport().await;
        drop(driver);
        assert!(Transport::<Local>::send_bytes(&wire, &[1]).await.is_err());
    }

    #[future_form(Sendable, Local)]
    impl<Async: FutureForm> HttpClient<Async> for AlwaysFailHttp {
        type Error = MockHttpError;

        fn post(
            &self,
            _url: &str,
            headers: &[(&str, &str)],
            _body: Vec<u8>,
        ) -> Async::Future<'_, Result<HttpResponse, Self::Error>> {
            // This legacy adapter does not promise to retain response
            // headers, so the poll loop must never request batched frames.
            assert!(
                !headers
                    .iter()
                    .any(|(_, value)| value.contains(crate::batch::MEDIA_TYPE))
            );
            self.calls.fetch_add(1, Ordering::SeqCst);
            Async::from_future(async { Err(MockHttpError) })
        }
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

    /// Count requests and return a fixed status or a network error.
    #[derive(Clone)]
    struct FixedStatusHttp {
        status: Option<u16>,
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
                    status: status.ok_or(MockHttpError)?,
                    body: Vec::new(),
                    headers: Vec::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn failed_upload_closes_both_directions_without_replay() -> testresult::TestResult {
        use subduction_core::transport::Transport;
        for status in [Some(404), Some(410), Some(413), Some(503), None] {
            let conn = HttpLongPollTransport::new(PeerId::new([4; 32]));
            let calls = Arc::new(AtomicU32::new(0));
            let http = FixedStatusHttp {
                status,
                calls: calls.clone(),
            };
            let (tx, rx) = async_channel::bounded(1);
            conn.set_cancel_guard(tx).await;
            // Leave another frame queued after a full batch.
            for value in 0..65u8 {
                Transport::<Sendable>::send_bytes(&conn, &[value]).await?;
            }
            tokio::time::timeout(
                Duration::from_secs(1),
                send_loop::<Sendable, _>(
                    http,
                    "http://example.invalid/lp/send".into(),
                    SessionId::random(),
                    conn.clone(),
                    rx,
                    true,
                ),
            )
            .await?;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(1),
                    Transport::<Sendable>::recv_bytes(&conn)
                )
                .await?
                .is_err()
            );
            assert!(
                Transport::<Sendable>::send_bytes(&conn, &[3])
                    .await
                    .is_err()
            );
        }
        Ok(())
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
                status: Some(status),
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
