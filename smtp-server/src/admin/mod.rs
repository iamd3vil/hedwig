//! Read-only admin console: an embedded web page and the JSON API it polls.
//!
//! Opt-in through `[server.admin]`. The page and its assets are compiled
//! into the binary; there is no build step and nothing is fetched from
//! elsewhere. Queue data comes from dispatcher snapshots, so the console
//! reflects the live scheduler without touching the spool. Nothing here
//! changes queue state.
//!
//! Message envelopes are personal data, so a non-loopback bind requires
//! basic auth (see [`bind_addr`]). Basic auth over plain HTTP exposes the
//! credentials on the wire; terminate TLS in front of a non-local bind.

pub mod api;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode},
    Router,
};
use base64::Engine;
use miette::{miette, IntoDiagnostic, WrapErr};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{CfgAdmin, CfgAuth};
use crate::logqueue::dispatcher::DispatcherHandle;
use crate::logqueue::MessageId;
use api::{MessageQuery, MessageView, ServerInfo, StateFilter};

const INDEX_HTML: &str = include_str!("ui/index.html");
const APP_CSS: &str = include_str!("ui/app.css");
const APP_JS: &str = include_str!("ui/app.js");
const FAVICON_SVG: &str = include_str!("ui/favicon.svg");

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
     style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'";

/// Parse and check the admin bind address. A non-loopback address needs
/// auth: the console shows senders, recipients and remote SMTP replies.
pub fn bind_addr(cfg: &CfgAdmin) -> miette::Result<SocketAddr> {
    let addr: SocketAddr = cfg
        .bind
        .parse()
        .into_diagnostic()
        .wrap_err("invalid admin bind address")?;
    match &cfg.auth {
        Some(auth) if auth.username.is_empty() || auth.password.is_empty() => Err(miette!(
            "server.admin.auth needs a non-empty username and password"
        )),
        None if !addr.ip().is_loopback() => Err(miette!(
            "server.admin binds {addr}, which is not a loopback address; \
             set server.admin.auth or bind to a loopback address"
        )),
        _ => Ok(addr),
    }
}

#[derive(Clone)]
struct AdminState(Arc<Inner>);

struct Inner {
    info: ServerInfo,
    /// `None` on the legacy filesystem backend.
    queue: Option<DispatcherHandle>,
    auth: Option<CfgAuth>,
}

/// Spawn the admin HTTP server. `addr` comes from [`bind_addr`].
pub fn spawn_admin_server(
    addr: SocketAddr,
    auth: Option<CfgAuth>,
    info: ServerInfo,
    queue: Option<DispatcherHandle>,
    shutdown: CancellationToken,
) {
    info!(%addr, auth = auth.is_some(), "starting admin console");
    if auth.is_some() && !addr.ip().is_loopback() {
        warn!(%addr, "admin console uses basic auth over plain HTTP; terminate TLS in front of it");
    }
    let state = AdminState(Arc::new(Inner { info, queue, auth }));

    tokio::spawn(async move {
        let listener = match TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(err) => {
                error!(%addr, error = %err, "failed to bind admin console");
                return;
            }
        };
        let app = Router::new().fallback(move |req| handle(state.clone(), req));
        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
        {
            error!(%addr, error = %err, "admin console exited unexpectedly");
        } else {
            info!(%addr, "admin console stopped");
        }
    });
}

async fn handle(state: AdminState, req: Request<Body>) -> Response<Body> {
    let mut response = route(&state, req.method(), req.headers(), req.uri().clone()).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

async fn route(
    state: &AdminState,
    method: &Method,
    headers: &HeaderMap,
    uri: axum::http::Uri,
) -> Response<Body> {
    if let Some(auth) = &state.0.auth {
        if !authorized(headers, auth) {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    header::WWW_AUTHENTICATE,
                    r#"Basic realm="hedwig admin", charset="UTF-8""#,
                )
                .body(Body::from("unauthorized"))
                .expect("failed to build 401 response");
        }
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        return error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let query = uri.query().unwrap_or("");
    match uri.path() {
        "/" | "/index.html" => asset(INDEX_HTML, "text/html; charset=utf-8"),
        "/app.css" => asset(APP_CSS, "text/css; charset=utf-8"),
        "/app.js" => asset(APP_JS, "text/javascript; charset=utf-8"),
        "/favicon.svg" => asset(FAVICON_SVG, "image/svg+xml"),
        "/api/overview" => overview(state).await,
        "/api/messages" => messages(state, query).await,
        path => match path.strip_prefix("/api/messages/") {
            Some(id) => message(state, id).await,
            None => error(StatusCode::NOT_FOUND, "not found"),
        },
    }
}

/// Constant-time check of an `Authorization: Basic` header.
fn authorized(headers: &HeaderMap, auth: &CfgAuth) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, encoded)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Some(colon) = decoded.iter().position(|&b| b == b':') else {
        return false;
    };
    let user_ok = crate::constant_time_eq(&decoded[..colon], auth.username.as_bytes());
    let pass_ok = crate::constant_time_eq(&decoded[colon + 1..], auth.password.as_bytes());
    user_ok & pass_ok
}

fn asset(body: &'static str, content_type: &'static str) -> Response<Body> {
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from(body))
        .expect("failed to build asset response")
}

fn json(status: StatusCode, value: &impl Serialize) -> Response<Body> {
    match serde_json::to_vec(value) {
        Ok(body) => Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(body))
            .expect("failed to build json response"),
        Err(err) => {
            error!(error = %err, "failed to encode admin response");
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("failed to encode response"))
                .expect("failed to build 500 response")
        }
    }
}

fn error(status: StatusCode, message: &str) -> Response<Body> {
    #[derive(Serialize)]
    struct ErrorBody<'a> {
        error: &'a str,
    }
    json(status, &ErrorBody { error: message })
}

fn no_queue() -> Response<Body> {
    error(
        StatusCode::NOT_FOUND,
        "message browsing needs storage_type = \"log\"",
    )
}

fn stopping() -> Response<Body> {
    error(StatusCode::SERVICE_UNAVAILABLE, "queue is shutting down")
}

async fn overview(state: &AdminState) -> Response<Body> {
    let counters = crate::metrics::delivery_totals();
    let Some(queue) = &state.0.queue else {
        return json(
            StatusCode::OK,
            &api::Overview {
                server: &state.0.info,
                counters,
                queue: None,
                domains: None,
                storage: None,
            },
        );
    };
    let Some(snapshot) = queue.snapshot().await else {
        return stopping();
    };
    let (queue, domains, storage) = tokio::task::spawn_blocking(move || {
        let disk_free = snapshot
            .shards
            .first()
            .and_then(|s| crate::logqueue::spool::disk_free_bytes(&s.dir).ok());
        (
            api::queue_counts(&snapshot),
            api::domain_counts(&snapshot),
            api::storage_view(&snapshot, disk_free),
        )
    })
    .await
    .expect("admin overview task panicked");
    json(
        StatusCode::OK,
        &api::Overview {
            server: &state.0.info,
            counters,
            queue: Some(queue),
            domains: Some(domains),
            storage: Some(storage),
        },
    )
}

fn parse_message_query(query: &str) -> Result<MessageQuery, String> {
    let mut q = MessageQuery {
        limit: api::DEFAULT_PAGE_SIZE,
        ..Default::default()
    };
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match &*key {
            "state" => {
                q.state = Some(
                    StateFilter::parse(&value).ok_or_else(|| format!("unknown state {value:?}"))?,
                )
            }
            "q" => q.search = Some(value.into_owned()),
            "limit" => q.limit = value.parse().map_err(|_| "limit must be a number")?,
            "offset" => q.offset = value.parse().map_err(|_| "offset must be a number")?,
            _ => {}
        }
    }
    Ok(q)
}

async fn messages(state: &AdminState, query: &str) -> Response<Body> {
    let Some(queue) = &state.0.queue else {
        return no_queue();
    };
    let query = match parse_message_query(query) {
        Ok(q) => q,
        Err(msg) => return error(StatusCode::BAD_REQUEST, &msg),
    };
    let Some(snapshot) = queue.snapshot().await else {
        return stopping();
    };
    let mut page = tokio::task::spawn_blocking(move || api::message_page(&snapshot, &query))
        .await
        .expect("admin message page task panicked");
    futures::future::join_all(page.items.iter_mut().map(|view| fill_envelope(queue, view))).await;
    json(StatusCode::OK, &page)
}

async fn message(state: &AdminState, id: &str) -> Response<Body> {
    let Some(queue) = &state.0.queue else {
        return no_queue();
    };
    let Ok(id) = MessageId::parse(id) else {
        return error(StatusCode::BAD_REQUEST, "not a message ID");
    };
    let Some(snapshot) = queue.snapshot().await else {
        return stopping();
    };
    let Some(job) = snapshot.jobs.iter().find(|j| j.id == id) else {
        return error(StatusCode::NOT_FOUND, "not queued");
    };
    let mut view = MessageView::from_job(job);
    fill_envelope(queue, &mut view).await;
    json(StatusCode::OK, &view)
}

/// Jobs recovered from a checkpoint have no envelope until first dispatch;
/// read it from the payload header so the console can show it.
async fn fill_envelope(queue: &DispatcherHandle, view: &mut MessageView) {
    if !view.needs_envelope() {
        return;
    }
    let (id, location) = view.key;
    match queue.read_envelope(id, location).await {
        Ok((sender, recipients, enqueue_ms)) => view.set_envelope(sender, recipients, enqueue_ms),
        // The message may have been delivered and its segment reclaimed
        // since the snapshot; show it without an envelope.
        Err(err) => debug!(%id, error = %err, "admin: could not read envelope"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(bind: &str, auth: Option<(&str, &str)>) -> CfgAdmin {
        CfgAdmin {
            bind: bind.into(),
            auth: auth.map(|(u, p)| CfgAuth {
                username: u.into(),
                password: p.into(),
            }),
        }
    }

    fn state(auth: Option<(&str, &str)>) -> AdminState {
        AdminState(Arc::new(Inner {
            info: ServerInfo {
                version: "test",
                hostname: "mx.test".into(),
                started_at_ms: 0,
                storage: "fs".into(),
                outbound: true,
                workers: 1,
            },
            queue: None,
            auth: cfg("127.0.0.1:0", auth).auth,
        }))
    }

    fn request(method: Method, uri: &str, auth: Option<&str>) -> Request<Body> {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(value) = auth {
            req = req.header(header::AUTHORIZATION, value);
        }
        req.body(Body::empty()).unwrap()
    }

    fn basic(user: &str, pass: &str) -> String {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Basic {token}")
    }

    async fn body_string(resp: Response<Body>) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn bind_policy_requires_auth_off_loopback() {
        assert!(bind_addr(&cfg("127.0.0.1:9091", None)).is_ok());
        assert!(bind_addr(&cfg("[::1]:9091", None)).is_ok());
        assert!(bind_addr(&cfg("0.0.0.0:9091", None)).is_err());
        assert!(bind_addr(&cfg("0.0.0.0:9091", Some(("ops", "s3cret")))).is_ok());
        assert!(bind_addr(&cfg("0.0.0.0:9091", Some(("ops", "")))).is_err());
        assert!(bind_addr(&cfg("not an address", None)).is_err());
    }

    #[test]
    fn basic_auth_checks_both_fields() {
        let auth = CfgAuth {
            username: "ops".into(),
            password: "pa:ss".into(),
        };
        let headers = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            h
        };
        assert!(authorized(&headers(&basic("ops", "pa:ss")), &auth));
        assert!(authorized(
            &headers(&basic("ops", "pa:ss").replace("Basic", "basic")),
            &auth
        ));
        assert!(!authorized(&headers(&basic("ops", "nope")), &auth));
        assert!(!authorized(&headers(&basic("root", "pa:ss")), &auth));
        assert!(!authorized(&headers("Bearer abc"), &auth));
        assert!(!authorized(&headers("Basic !!!"), &auth));
        assert!(!authorized(&HeaderMap::new(), &auth));
    }

    #[tokio::test]
    async fn serves_page_with_security_headers() {
        let resp = handle(state(None), request(Method::GET, "/", None)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert!(resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("script-src 'self'"));
        assert!(body_string(resp).await.contains("app.js"));

        let resp = handle(state(None), request(Method::GET, "/app.js", None)).await;
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn requires_auth_when_configured() {
        let st = state(Some(("ops", "s3cret")));
        let resp = handle(st.clone(), request(Method::GET, "/api/overview", None)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));

        let ok = basic("ops", "s3cret");
        let resp = handle(st, request(Method::GET, "/api/overview", Some(&ok))).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn read_only_and_fs_backend_responses() {
        let resp = handle(state(None), request(Method::POST, "/api/overview", None)).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        let resp = handle(state(None), request(Method::GET, "/api/overview", None)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["server"]["hostname"], "mx.test");
        assert!(body["queue"].is_null());
        assert!(body["counters"]["sent"].is_u64());

        let resp = handle(state(None), request(Method::GET, "/api/messages", None)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let resp = handle(state(None), request(Method::GET, "/nope", None)).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn message_query_parsing() {
        let q = parse_message_query("state=deferred&q=gmail.com&limit=10&offset=20").unwrap();
        assert_eq!(q.state, Some(StateFilter::Deferred));
        assert_eq!(q.search.as_deref(), Some("gmail.com"));
        assert_eq!((q.limit, q.offset), (10, 20));
        assert_eq!(
            parse_message_query("q=a%40b.com+x")
                .unwrap()
                .search
                .as_deref(),
            Some("a@b.com x")
        );
        assert_eq!(
            parse_message_query("").unwrap().limit,
            api::DEFAULT_PAGE_SIZE
        );
        assert!(parse_message_query("state=bounced").is_err());
        assert!(parse_message_query("limit=-1").is_err());
    }
}
