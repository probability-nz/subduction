//! Long-poll transport driver and Rust-only authenticated connection helpers.
use super::fetch_client::FetchHttpClient;
use crate::{signer::JsSigner, transport::OnDisconnect};
use alloc::string::{String, ToString};
use core::time::Duration;
use future_form::Local;
use futures::FutureExt;
use subduction_core::{
    authenticated::Authenticated,
    clock::Clock,
    peer::id::PeerId,
    spawn::Spawn,
    timeout::{TimedOut, Timeout},
    timestamp::TimestampSeconds,
    transport::Transport,
};
use subduction_crypto::nonce::Nonce;
use subduction_http_longpoll::{
    client::HttpLongPollClient, session::SessionId, transport::HttpLongPollTransport,
};
use thiserror::Error;
use wasm_bindgen::prelude::*;

/// Timeout backed by the host's setTimeout, also usable outside browsers.
#[derive(Debug, Clone, Copy)]
pub struct JsTimeout;
impl Timeout<Local> for JsTimeout {
    fn timeout<'a, T: 'a>(
        &'a self,
        dur: Duration,
        fut: futures::future::LocalBoxFuture<'a, T>,
    ) -> futures::future::LocalBoxFuture<'a, Result<T, TimedOut>> {
        use futures::future::{Either, select};

        async move {
            // Dropping Delay clears the timer and frees its callback. A JS
            // promise left pending by clearTimeout would retain its handlers.
            let delay = futures_timer::Delay::new(dur.min(Duration::from_millis(i32::MAX as u64)));
            match select(fut, delay).await {
                Either::Left((val, _)) => Ok(val),
                Either::Right(_) => Err(TimedOut),
            }
        }
        .boxed_local()
    }
}

#[wasm_bindgen(inline_js = r#"
// Capture the clock at module load; connection removal reads it under the
// core registry lock and must not look up an application callback there.
const performance = globalThis.performance;
const readClock = typeof performance?.now === 'function'
    ? performance.now.bind(performance) : Date.now.bind(Date);
let last = 0;
export function monotonicMilliseconds() {
    const elapsed = readClock();
    if (Number.isFinite(elapsed) && elapsed > last) last = elapsed;
    return last;
}

"#)]
extern "C" {
    #[wasm_bindgen(js_name = monotonicMilliseconds)]
    fn monotonic_milliseconds() -> f64;
}

impl Clock<Local> for JsTimeout {
    fn monotonic() -> Duration {
        Duration::from_secs_f64(monotonic_milliseconds().max(0.0) / 1000.0)
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn wall_time() -> TimestampSeconds {
        TimestampSeconds::new((js_sys::Date::now() / 1000.0) as u64)
    }

    fn sleep(&self, duration: Duration) -> futures::future::LocalBoxFuture<'_, ()> {
        async move {
            let _ = self
                .timeout(duration, core::future::pending::<()>().boxed_local())
                .await;
        }
        .boxed_local()
    }
}

/// Private resource driver implementing the structural JS byte-transport service.
#[wasm_bindgen(js_name = SubductionHttpLongPoll, private, skip_typescript)]
#[derive(Debug, Clone)]
pub struct WasmHttpLongPoll {
    inner: HttpLongPollTransport,
    on_disconnect: OnDisconnect,
}
impl WasmHttpLongPoll {
    pub(crate) fn new(inner: HttpLongPollTransport) -> Self {
        Self {
            inner,
            on_disconnect: OnDisconnect::default(),
        }
    }
}
/// Failure of a driver method.
#[derive(Debug, Clone, Copy, Error)]
pub enum WasmHttpLongPollError {
    /// Outbound channel closed.
    #[error(transparent)]
    Send(#[from] subduction_http_longpoll::error::SendError),
    /// Inbound channel closed.
    #[error(transparent)]
    Recv(#[from] subduction_http_longpoll::error::RecvError),
    /// Disconnect failed.
    #[error(transparent)]
    Disconnect(#[from] subduction_http_longpoll::error::DisconnectionError),
}
impl From<WasmHttpLongPollError> for JsValue {
    fn from(err: WasmHttpLongPollError) -> Self {
        let error = js_sys::Error::new(&err.to_string());
        error.set_name(match err {
            WasmHttpLongPollError::Send(_) => "HttpLongPollSendError",
            WasmHttpLongPollError::Recv(_) => "HttpLongPollRecvError",
            WasmHttpLongPollError::Disconnect(_) => "HttpLongPollDisconnectError",
        });
        error.into()
    }
}
#[wasm_bindgen(js_class = SubductionHttpLongPoll)]
impl WasmHttpLongPoll {
    /// Send an owned frame.
    /// # Errors
    /// Returns an error when the outbound channel is closed.
    #[wasm_bindgen(js_name = sendBytes)]
    pub async fn send_bytes(&self, bytes: &[u8]) -> Result<(), WasmHttpLongPollError> {
        Transport::<Local>::send_bytes(&self.inner, bytes).await?;
        Ok(())
    }
    /// Receive a frame.
    /// # Errors
    /// Returns an error when the inbound channel is closed.
    #[wasm_bindgen(js_name = recvBytes)]
    pub async fn recv_bytes(&self) -> Result<js_sys::Uint8Array, WasmHttpLongPollError> {
        let bytes = Transport::<Local>::recv_bytes(&self.inner).await?;
        Ok(js_sys::Uint8Array::from(bytes.as_slice()))
    }
    /// Disconnect and notify the runtime observer.
    /// # Errors
    /// Propagates disconnect failures.
    pub async fn disconnect(&self) -> Result<(), WasmHttpLongPollError> {
        Transport::<Local>::disconnect(&self.inner).await?;
        self.on_disconnect.fire();
        Ok(())
    }

    /// Add a listener for this transport's disconnect. Each listener fires once.
    #[wasm_bindgen(js_name = onDisconnect)]
    pub fn on_disconnect(&self, callback: js_sys::Function) {
        self.on_disconnect.add(callback);
    }
}
fn make_client(url: &str) -> HttpLongPollClient<FetchHttpClient> {
    HttpLongPollClient::new(url, FetchHttpClient::new())
}

// The task ends after both fetch loops stop and the bounded disconnect
// request finishes. Share that completion with all callers and observers.
#[wasm_bindgen(inline_js = r#"
// A listener can capture its own transport. The background task must
// not retain that cycle, or the close handle can never be finalized.
function notify(ref) { ref.deref()?.(); }
function closed(name) {
    const error = new Error("Long-poll transport closed");
    error.name = name;
    return Promise.reject(error);
}
export function managedLongPoll(driver, done, close) {
    let finish;
    const stopped = new Promise(resolve => {
        finish = () => {
            // A closed handle must neither expose nor retain queued frames.
            driver = close = undefined;
            resolve();
        };
    });
    done.then(notify.bind(null, new WeakRef(finish)));
    return {
        sendBytes(bytes) { return driver?.sendBytes(bytes) ?? closed("HttpLongPollSendError"); },
        recvBytes() { return driver?.recvBytes() ?? closed("HttpLongPollRecvError"); },
        disconnect() { close?.(); return done.then(finish); },
        onDisconnect(callback) {
            stopped.then(() => callback()).catch(error => console.error("onDisconnect callback threw", error));
        },
    };
}
"#)]
extern "C" {
    #[wasm_bindgen(catch, js_name = managedLongPoll)]
    fn managed_long_poll(
        driver: JsValue,
        done: js_sys::Promise,
        close: JsValue,
    ) -> Result<super::JsTransport, JsValue>;
}

/// Create a fresh transport for each `Subduction.dial` attempt.
/// Pass the server base URL without the `/lp` suffix. The dialer owns authentication.
///
/// # Errors
/// Rejects non-HTTP URLs, credentials, queries, fragments and hosts without `WeakRef`.
#[wasm_bindgen(js_name = openLongPollTransport)]
#[allow(clippy::unused_async)] // The JS dialer expects a Promise even for invalid URLs.
pub async fn open_long_poll_transport(address: String) -> Result<super::JsTransport, JsValue> {
    let url = web_sys::Url::new(&address)?;
    if !matches!(url.protocol().as_str(), "http:" | "https:")
        || !url.username().is_empty()
        || !url.password().is_empty()
        || url.href().contains(['?', '#'])
    {
        return Err(js_sys::TypeError::new(
            "Expected an HTTP(S) base URL without credentials, query or fragment",
        )
        .into());
    }
    let (wire, task) =
        HttpLongPollClient::new(&url.href(), super::fetch_client::DialerFetch).open_transport();
    let done = wasm_bindgen_futures::future_to_promise(async move {
        task.await;
        Ok(JsValue::UNDEFINED)
    });
    // Pending reads borrow the driver, so keep the JS close handle independent.
    let guard = scopeguard::guard(wire.clone(), |wire| wire.close());
    let close = Closure::<dyn Fn()>::new(move || guard.close());
    managed_long_poll(
        WasmHttpLongPoll::new(wire.clone()).into(),
        done,
        close.into_js_value(),
    )
    .inspect_err(|_| wire.close())
}

fn host_from_url(url: &str) -> String {
    let without_scheme = url.find("://").map_or(url, |i| &url[i + 3..]);
    without_scheme
        .find('/')
        .map_or(without_scheme, |i| &without_scheme[..i])
        .into()
}
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
fn js_now() -> TimestampSeconds {
    TimestampSeconds::new((js_sys::Date::now() / 1000.0) as u64)
}
pub(crate) async fn connect_authenticated(
    url: &str,
    signer: &JsSigner,
    peer: &PeerId,
    nonce: Nonce,
    spawner: &crate::runtime::WasmSpawn,
) -> Result<(Authenticated<HttpLongPollTransport, Local>, SessionId), LongPollTransportError> {
    let result = make_client(url)
        .connect(signer, *peer, js_now(), nonce)
        .await
        .map_err(|e| LongPollTransportError::Connection(e.to_string()))?;
    spawner.spawn(result.poll_task);
    spawner.spawn(result.send_task);
    Ok((result.authenticated, result.session_id))
}
pub(crate) async fn connect_discover_authenticated(
    url: &str,
    signer: &JsSigner,
    service: Option<String>,
    nonce: Nonce,
    spawner: &crate::runtime::WasmSpawn,
) -> Result<(Authenticated<HttpLongPollTransport, Local>, SessionId), LongPollTransportError> {
    let service = service.unwrap_or_else(|| host_from_url(url));
    let result = make_client(url)
        .connect_discover(signer, &service, js_now(), nonce)
        .await
        .map_err(|e| LongPollTransportError::Connection(e.to_string()))?;
    spawner.spawn(result.poll_task);
    spawner.spawn(result.send_task);
    Ok((result.authenticated, result.session_id))
}
/// Failure while connecting or authenticating a long-poll session.
#[derive(Debug, Error)]
pub enum LongPollTransportError {
    /// Connection or handshake failed.
    #[error("long-poll connection failed: {0}")]
    Connection(String),
}
impl From<LongPollTransportError> for JsValue {
    fn from(err: LongPollTransportError) -> Self {
        let error = js_sys::Error::new(&err.to_string());
        error.set_name("LongPollTransportError");
        error.into()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_from_url_with_scheme_and_path() {
        assert_eq!(host_from_url("https://example.com/path"), "example.com");
    }
    #[test]
    fn host_from_url_with_scheme_and_port() {
        assert_eq!(host_from_url("http://localhost:8080/api"), "localhost:8080");
    }
    #[test]
    fn host_from_url_without_scheme() {
        assert_eq!(host_from_url("example.com/path"), "example.com");
    }
    #[test]
    fn host_from_url_bare_host() {
        assert_eq!(host_from_url("localhost"), "localhost");
    }
    #[test]
    fn host_from_url_with_port_no_path() {
        assert_eq!(host_from_url("http://localhost:8080"), "localhost:8080");
    }
}
