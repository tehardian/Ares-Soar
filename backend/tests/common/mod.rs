#![allow(dead_code)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use ares_backend::app::{AppState, router};
use ares_backend::config::Config;
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

pub fn test_config() -> Config {
    let mut m: HashMap<String, String> = std::env::vars().collect();
    for (k, t) in [
        ("DATABASE_URL", "TEST_DATABASE_URL"),
        ("MIGRATION_DATABASE_URL", "TEST_MIGRATION_DATABASE_URL"),
        ("REDIS_URL", "TEST_REDIS_URL"),
    ] {
        let v = m.get(t).cloned().unwrap_or_else(|| panic!("{t} not set"));
        m.insert(k.into(), v);
    }
    m.insert("APP_ENV".into(), "test".into());
    // Tests never call the real Claude API.
    m.remove("ANTHROPIC_API_KEY");
    m.insert("WAZUH_WEBHOOK_TOKEN".into(), WAZUH_TOKEN.into());
    let intel = intel_mock();
    for (k, v) in [
        ("VIRUSTOTAL_API_KEY", "k-vt".to_string()),
        ("OTX_API_KEY", "k-otx".to_string()),
        ("ABUSEIPDB_API_KEY", "k-abuse".to_string()),
        ("VIRUSTOTAL_BASE_URL", format!("http://{intel}/vt")),
        ("OTX_BASE_URL", format!("http://{intel}/otx")),
        ("ABUSEIPDB_BASE_URL", format!("http://{intel}/abuse")),
        ("THEHIVE_BASE_URL", format!("http://{intel}/hive")),
        ("THEHIVE_API_KEY", "k-hive".to_string()),
        ("CORTEX_BASE_URL", format!("http://{intel}/cortex")),
        ("CORTEX_API_KEY", "k-cortex".to_string()),
        ("CORTEX_ANALYZER_ID", "an-1".to_string()),
        (
            "SHUFFLE_WEBHOOK_URL",
            format!("http://{intel}/shuffle/hook"),
        ),
    ] {
        m.insert(k.into(), v);
    }
    m.insert("TRUSTED_PROXIES".into(), "127.0.0.1".into());
    // base64 of 32 bytes "ares-test-encryption-key-32bytes".
    m.insert(
        "ENCRYPTION_KEY".into(),
        "YXJlcy10ZXN0LWVuY3J5cHRpb24ta2V5LTMyYnl0ZXM=".into(),
    );
    Config::from_map(&m).expect("test config")
}

pub async fn test_state() -> AppState {
    let config = test_config();
    ares_backend::db::migrate(&config.migration_database_url)
        .await
        .expect("migrate test db");
    AppState::connect(Arc::new(config))
        .await
        .expect("connect test services")
}

pub async fn test_app() -> (Router, AppState) {
    let state = test_state().await;
    let app =
        router(state.clone()).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    (app, state)
}

pub async fn send(
    app: &Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

pub fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

pub fn get_with(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap()
}

pub fn json_req(method: &str, uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

pub const TEST_PASSWORD: &str = "correct-horse-battery";
pub const WAZUH_TOKEN: &str = "test-wazuh-token-0123456789abcdef0123";

/// Inserts an active user with TEST_PASSWORD and a unique name.
pub async fn create_user(st: &AppState, role: &str) -> (uuid::Uuid, String) {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = HASH.get_or_init(|| ares_backend::auth::password::hash(TEST_PASSWORD).unwrap());
    let name = format!("ares-test-{}", uuid::Uuid::new_v4());
    let id = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&name)
    .bind(hash)
    .bind(role)
    .fetch_one(&st.db)
    .await
    .unwrap();
    (id, name)
}

/// A fresh client IP per test so rate-limit counters don't collide.
pub fn rand_ip() -> String {
    let b = uuid::Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2])
}

pub fn login(user: &str, pass: &str, ip: &str) -> Request<Body> {
    let body = serde_json::json!({ "username": user, "password": pass }).to_string();
    let mut r = json_req("POST", "/api/auth/login", None, &body);
    r.headers_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    r
}

/// "ares_session=<value>" from a Set-Cookie response header.
pub fn cookie_of(h: &axum::http::HeaderMap) -> String {
    h.get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// Logs in a fresh user of `role`; returns its id, name and cookie.
pub async fn session_for(app: &Router, st: &AppState, role: &str) -> (uuid::Uuid, String, String) {
    let (id, name) = create_user(st, role).await;
    let (s, h, _) = send(app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    assert_eq!(s, StatusCode::OK);
    (id, name, cookie_of(&h))
}

/// A fake Redis that answers every command with an error, or nothing at all once `silent` is set.
pub async fn fake_redis(silent: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let silent = silent.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if silent.load(std::sync::atomic::Ordering::SeqCst) {
                        continue;
                    }
                    let cmds = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .filter(|l| l.starts_with('*'))
                        .count();
                    for _ in 0..cmds {
                        if s.write_all(b"-ERR down\r\n").await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    format!("redis://{addr}/0")
}

/// Hits per "provider:ip" on the fake threat-intel server.
pub static INTEL_HITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn intel_hits(provider: &str, ip: &str) -> usize {
    let key = format!("{provider}:{ip}");
    INTEL_HITS
        .lock()
        .unwrap()
        .iter()
        .filter(|k| **k == key)
        .count()
}

/// A fake VirusTotal / OTX / AbuseIPDB on its own thread (outlives each test's runtime).
/// IPs ending in .66 are bad, .9 make AbuseIPDB rate-limit and VirusTotal fail, others are clean.
pub fn intel_mock() -> std::net::SocketAddr {
    use axum::extract::{Path, Query};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use serde_json::json;
    static ADDR: std::sync::OnceLock<std::net::SocketAddr> = std::sync::OnceLock::new();
    fn key_ok(h: &HeaderMap, name: &str, want: &str) -> bool {
        h.get(name).and_then(|v| v.to_str().ok()) == Some(want)
    }
    fn hit(p: &str, ip: &str) {
        INTEL_HITS.lock().unwrap().push(format!("{p}:{ip}"));
    }
    async fn abuse(
        h: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        let ip = q.get("ipAddress").cloned().unwrap_or_default();
        hit("abuseipdb", &ip);
        if !key_ok(&h, "Key", "k-abuse") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        match ip.rsplit('.').next() {
            Some("9") => StatusCode::TOO_MANY_REQUESTS.into_response(),
            Some("66") => axum::Json(json!({"data": {"abuseConfidenceScore": 90, "totalReports": 12, "countryCode": "NL", "isp": "Bad ISP"}})).into_response(),
            _ => axum::Json(json!({"data": {"abuseConfidenceScore": 0, "totalReports": 0, "countryCode": "US", "isp": "Clean ISP"}})).into_response(),
        }
    }
    async fn vt(h: HeaderMap, Path(ip): Path<String>) -> axum::response::Response {
        hit("virustotal", &ip);
        if !key_ok(&h, "x-apikey", "k-vt") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let stats = match ip.rsplit('.').next() {
            Some("9") => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            Some("66") => {
                json!({"malicious": 5, "suspicious": 1, "harmless": 60, "undetected": 24})
            }
            _ => json!({"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20}),
        };
        axum::Json(json!({"data": {"attributes": {"last_analysis_stats": stats, "country": "NL", "as_owner": "AS-X", "reputation": -5}}})).into_response()
    }
    async fn otx(h: HeaderMap, Path(ip): Path<String>) -> axum::response::Response {
        hit("otx", &ip);
        if !key_ok(&h, "X-OTX-API-KEY", "k-otx") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let n = if ip.ends_with(".66") { 3 } else { 0 };
        axum::Json(json!({"pulse_info": {"count": n}, "country_name": "Netherlands", "asn": "AS1"}))
            .into_response()
    }
    fn bearer(h: &HeaderMap, want: &str) -> bool {
        key_ok(h, "authorization", &format!("Bearer {want}"))
    }
    async fn hive(
        h: HeaderMap,
        axum::Json(b): axum::Json<serde_json::Value>,
    ) -> axum::response::Response {
        if !bearer(&h, "k-hive") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        assert!(b["title"].as_str().unwrap().starts_with("[INC-"));
        (
            StatusCode::CREATED,
            axum::Json(json!({"_id": "~4096", "number": 7})),
        )
            .into_response()
    }
    async fn cortex_run(h: HeaderMap, Path(an): Path<String>) -> axum::response::Response {
        if !bearer(&h, "k-cortex") || an != "an-1" {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        axum::Json(json!({"id": "job-1", "status": "Waiting"})).into_response()
    }
    async fn cortex_wait(Path(job): Path<String>) -> axum::response::Response {
        axum::Json(
            json!({"id": job, "status": "Success", "report": {"summary": {"taxonomies": [
            {"namespace": "Mock", "predicate": "Score", "value": "90", "level": "malicious"}]}}}),
        )
        .into_response()
    }
    async fn shuffle_hook() -> axum::response::Response {
        axum::Json(json!({"success": true, "execution_id": "ex-1"})).into_response()
    }
    async fn hive_me(h: HeaderMap) -> axum::response::Response {
        if !bearer(&h, "k-hive") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        axum::Json(json!({"_id": "~1", "login": "ares@lab"})).into_response()
    }
    async fn cortex_analyzer(h: HeaderMap, Path(an): Path<String>) -> axum::response::Response {
        if !bearer(&h, "k-cortex") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if an != "an-1" {
            return StatusCode::NOT_FOUND.into_response();
        }
        axum::Json(json!({"id": an, "name": "Mock_1_0"})).into_response()
    }
    *ADDR.get_or_init(|| {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let app = axum::Router::new()
                    .route("/abuse/api/v2/check", axum::routing::get(abuse))
                    .route("/vt/api/v3/ip_addresses/{ip}", axum::routing::get(vt))
                    .route(
                        "/otx/api/v1/indicators/IPv4/{ip}/general",
                        axum::routing::get(otx),
                    )
                    .route("/hive/api/v1/user/current", axum::routing::get(hive_me))
                    .route(
                        "/cortex/api/analyzer/{an}",
                        axum::routing::get(cortex_analyzer),
                    )
                    .route("/hive/api/v1/case", axum::routing::post(hive))
                    .route(
                        "/cortex/api/analyzer/{an}/run",
                        axum::routing::post(cortex_run),
                    )
                    .route(
                        "/cortex/api/job/{job}/waitreport",
                        axum::routing::get(cortex_wait),
                    )
                    .route("/shuffle/hook", axum::routing::post(shuffle_hook));
                let l = tokio::net::TcpListener::from_std(l).unwrap();
                axum::serve(l, app).await.unwrap();
            });
        });
        addr
    })
}

/// A random public-looking IPv4 ending in `last` (never sent anywhere but the mock).
pub fn public_ip(last: u8) -> String {
    let b = uuid::Uuid::new_v4().into_bytes();
    format!("{}.{}.{}.{last}", 11 + b[2] % 80, b[0], b[1])
}
