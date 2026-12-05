//! 跨设备远程审批 Web 控制台与独立 HTTP API（挂载于 `/approval`）。
//! 安全边界：
//! - 默认关闭：未启用时所有路径统一返回 404；
//! - 凭证完全隔离：拒绝携带 `Authorization` 头的请求，只接受独立 `HttpOnly` 会话 Cookie (`mas_...`)；
//! - 严格 CSRF 与安全响应头：校验 `X-MuseLink-CSRF` + `Sec-Fetch-Site` + `Origin`，禁用内联脚本与 iframe 嵌入；
//! - 仅提供审批、限时免审批、状态观测与 L1 紧急撤销，禁止远程修改本机 `AccessPolicy`。

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::api::ApiState;
use super::audit::{AuditEntry, now_iso};
use super::exec_policy::RiskTier;
use super::exec_runtime::{
    ApprovalActor, ApprovalDecision, MAX_TIMED_GRANT_SECS, MIN_TIMED_GRANT_SECS, TimedGrantTier,
};
use super::remote_approval::{
    APPROVAL_COOKIE_NAME, APPROVAL_CSRF_HEADER, AuthenticatedRemoteDevice, PairError,
    PinVerifyError, RemoteApprovalRuntime,
};

const INDEX_HTML: &str = include_str!("remote_approval_assets/index.html");
const APP_CSS: &str = include_str!("remote_approval_assets/app.css");
const APP_JS: &str = include_str!("remote_approval_assets/app.js");
const APP_ICON_PNG: &[u8] = include_bytes!("../../icons/128x128.png");

const MAX_JSON_BODY: usize = 8 * 1024;
const DEFAULT_POLL_WAIT_MS: u64 = 20_000;
const MIN_POLL_WAIT_MS: u64 = 500;
const MAX_POLL_WAIT_MS: u64 = 25_000;

const CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

pub(crate) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/app.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/icon.png", get(serve_icon))
        .route("/api/state", get(api_state))
        .route("/api/poll", get(api_poll))
        .route("/api/pair", post(api_pair))
        .route("/api/device-name", post(api_rename_device))
        .route("/api/logout", post(api_logout))
        .route("/api/approvals/{id}/decide", post(api_decide_approval))
        .route("/api/timed-grants", post(api_grant_timed))
        .route("/api/timed-grants/revoke", post(api_revoke_timed))
        .route("/api/sessions/revoke", post(api_revoke_sessions))
        .route("/api/tokens/{id}/disable", post(api_disable_token))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(state)
}

fn security_headers(
    builder: axum::http::response::Builder,
    is_html: bool,
) -> axum::http::response::Builder {
    let builder = builder
        .header(header::CACHE_CONTROL, "no-store")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY");
    if is_html {
        builder.header("content-security-policy", CSP_HEADER)
    } else {
        builder
    }
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    security_headers(
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8"),
        false,
    )
    .body(Body::from(bytes))
    .unwrap()
}

fn asset_response(content_type: &'static str, body: &'static str, is_html: bool) -> Response {
    security_headers(
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type),
        is_html,
    )
    .body(Body::from(body))
    .unwrap()
}

fn reject_if_disabled_or_bearer(state: &ApiState, headers: &HeaderMap) -> Result<(), Response> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "agent_token_not_allowed", "message": "Authorization bearer tokens are forbidden on /approval"}),
        ));
    }
    let Some(remote) = state.remote_approval() else {
        return Err(json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "not found"}),
        ));
    };
    if !remote.is_enabled() {
        return Err(json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "not found"}),
        ));
    }
    Ok(())
}

fn reject_cross_site(headers: &HeaderMap) -> Result<(), Response> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && sfs.eq_ignore_ascii_case("cross-site")
    {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "cross_site_rejected"}),
        ));
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok())
    {
        let origin_host = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest))
            .unwrap_or("");
        if !origin_host.eq_ignore_ascii_case(host) {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({"error": "origin_mismatch"}),
            ));
        }
    }
    Ok(())
}

fn authenticate_request(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<AuthenticatedRemoteDevice, Response> {
    reject_if_disabled_or_bearer(state, headers)?;
    let remote = state.remote_approval().unwrap();
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    if let Some(device) = remote.authenticate_cookie(cookie) {
        return Ok(device);
    }
    if !remote.allow_unauth_attempt() {
        return Err(json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limited"}),
        ));
    }
    Err(json_response(
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    ))
}

fn authenticate_mutation(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<AuthenticatedRemoteDevice, Response> {
    reject_cross_site(headers)?;
    let device = authenticate_request(state, headers)?;
    let supplied = headers
        .get(APPROVAL_CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if supplied.len() != device.csrf_token.len()
        || supplied
            .as_bytes()
            .ct_eq(device.csrf_token.as_bytes())
            .unwrap_u8()
            != 1
    {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({"error": "csrf_invalid"}),
        ));
    }
    Ok(device)
}

fn is_https_request(headers: &HeaderMap) -> bool {
    if headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
    {
        return true;
    }
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host_only = host.split(':').next().unwrap_or(host);
        if !matches!(host_only, "127.0.0.1" | "localhost" | "[::1]" | "::1") {
            return true;
        }
    }
    false
}

/// P11：会话 Cookie 的 Secure 判定。控制器在场即意味着隧道供应商已
/// 配置（Serve / Funnel / Cloudflare 三种供应商的链路都是 HTTPS，见
/// ServiceController::exposure_mode），此时强制 Secure，不再依赖
/// X-Forwarded-Proto / Host 头推断——自建反代把 Host 改写为回环且未
/// 透传 XFP 的拓扑下，旧推断会让会话 Cookie 漏掉 Secure。无控制器
/// （本地直连的开发/测试形态）时回退旧推断。
fn session_cookie_secure(state: &ApiState, headers: &HeaderMap) -> bool {
    if state.controller().is_some() {
        return true;
    }
    is_https_request(headers)
}

fn build_session_cookie(secret: &str, secure: bool) -> String {
    if secure {
        format!(
            "{APPROVAL_COOKIE_NAME}={secret}; Path=/approval; HttpOnly; SameSite=Strict; Secure; Max-Age=2592000"
        )
    } else {
        format!(
            "{APPROVAL_COOKIE_NAME}={secret}; Path=/approval; HttpOnly; SameSite=Strict; Max-Age=2592000"
        )
    }
}

fn clear_session_cookie(secure: bool) -> String {
    if secure {
        format!(
            "{APPROVAL_COOKIE_NAME}=; Path=/approval; HttpOnly; SameSite=Strict; Secure; Max-Age=0"
        )
    } else {
        format!("{APPROVAL_COOKIE_NAME}=; Path=/approval; HttpOnly; SameSite=Strict; Max-Age=0")
    }
}

fn record_audit(
    state: &ApiState,
    method: &str,
    endpoint: &str,
    authed: bool,
    path: Option<String>,
    code: u16,
    actor: Option<String>,
) {
    state.audit().record(&AuditEntry {
        ts: now_iso(),
        client: "remote_approval".into(),
        method: method.into(),
        endpoint: Some(endpoint.into()),
        authed,
        root: None,
        path,
        code,
        bytes: None,
        search_backend: None,
        search_ms: None,
        token_id: None,
        token_name: None,
        actor,
    });
}

fn build_state_payload(state: &ApiState, auth: Option<&AuthenticatedRemoteDevice>) -> Value {
    let remote = state.remote_approval();
    let remote_snap = remote.map(|r| r.snapshot());
    let (host_name, language, exposure, exec_enabled) = match state.controller() {
        Some(ctrl) => (
            ctrl.remote_host_name(),
            ctrl.language_code().to_owned(),
            ctrl.exposure_mode().to_owned(),
            ctrl.exec_enabled(),
        ),
        None => (
            "MuseLink".to_owned(),
            "zh-CN".to_owned(),
            "local".to_owned(),
            state.exec().is_some_and(|e| e.is_enabled()),
        ),
    };

    let Some(device) = auth else {
        return json!({
            "authenticated": false,
        });
    };

    let (seq, pending_approvals, timed_grants, sessions, recent_execs) = match state.exec() {
        Some(exec) => (
            exec.subscribe_events().borrow().to_owned(),
            exec.pending_approvals(),
            exec.active_timed_grants(),
            exec.active_sessions(),
            exec.recent_executions(),
        ),
        None => (0, Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };

    let tokens: Vec<Value> = state
        .access()
        .map(|access| {
            access
                .agent_token_views(exec_enabled)
                .into_iter()
                .map(|t| {
                    let display_name = t
                        .muse_name
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| (!t.note.is_empty()).then(|| t.note.clone()))
                        .unwrap_or_else(|| t.token_hint.clone());
                    json!({
                        "id": t.id,
                        "display_name": display_name,
                        "note": t.note,
                        "token_hint": t.token_hint,
                        "enabled": t.enabled,
                        "effective_exec": t.effective_exec,
                        "effective_roots": t.effective_roots,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "authenticated": true,
        "device": {
            "id": device.device_id,
            "label": device.label,
        },
        "csrf_token": device.csrf_token,
        "host_name": host_name,
        "language": language,
        "exposure": exposure,
        "exec_enabled": exec_enabled,
        "mode": remote_snap.as_ref().map(|s| s.mode),
        "has_pin": remote_snap.as_ref().is_some_and(|s| s.has_pin),
        "pin_locked_until_ms": remote_snap.as_ref().and_then(|s| s.pin_locked_until_ms),
        "active_clients": remote_snap.as_ref().map_or(0, |s| s.active_clients),
        "seq": seq,
        "pending_approvals": pending_approvals,
        "timed_grants": timed_grants,
        "sessions": sessions,
        "tokens": tokens,
        "recent_execs": recent_execs,
    })
}

async fn read_json_body<T: for<'de> Deserialize<'de>>(body: Body) -> Result<T, Response> {
    let bytes = to_bytes(body, MAX_JSON_BODY).await.map_err(|_| {
        json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "payload_too_large"}),
        )
    })?;
    serde_json::from_slice(&bytes)
        .map_err(|_| json_response(StatusCode::BAD_REQUEST, json!({"error": "invalid_json"})))
}

async fn serve_index(State(state): State<ApiState>, req: Request) -> Response {
    if let Err(resp) = reject_if_disabled_or_bearer(&state, req.headers()) {
        return resp;
    }
    asset_response("text/html; charset=utf-8", INDEX_HTML, true)
}

async fn serve_css(State(state): State<ApiState>, req: Request) -> Response {
    if let Err(resp) = reject_if_disabled_or_bearer(&state, req.headers()) {
        return resp;
    }
    asset_response("text/css; charset=utf-8", APP_CSS, false)
}

async fn serve_js(State(state): State<ApiState>, req: Request) -> Response {
    if let Err(resp) = reject_if_disabled_or_bearer(&state, req.headers()) {
        return resp;
    }
    asset_response("application/javascript; charset=utf-8", APP_JS, false)
}

async fn serve_icon(State(state): State<ApiState>, req: Request) -> Response {
    if let Err(resp) = reject_if_disabled_or_bearer(&state, req.headers()) {
        return resp;
    }
    security_headers(
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/png"),
        false,
    )
    .body(Body::from(APP_ICON_PNG))
    .unwrap()
}

async fn not_found() -> Response {
    json_response(StatusCode::NOT_FOUND, json!({"error": "not found"}))
}

async fn api_state(State(state): State<ApiState>, req: Request) -> Response {
    if let Err(resp) = reject_if_disabled_or_bearer(&state, req.headers()) {
        return resp;
    }
    let remote = state.remote_approval().unwrap();
    let cookie = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let auth = remote.authenticate_cookie(cookie);
    json_response(StatusCode::OK, build_state_payload(&state, auth.as_ref()))
}

fn parse_poll_params(query: Option<&str>) -> (u64, u64) {
    let mut since = 0u64;
    let mut wait_ms = DEFAULT_POLL_WAIT_MS;
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "since" => {
                        if let Ok(n) = v.parse::<u64>() {
                            since = n;
                        }
                    }
                    "wait_ms" => {
                        if let Ok(n) = v.parse::<u64>() {
                            wait_ms = n.clamp(MIN_POLL_WAIT_MS, MAX_POLL_WAIT_MS);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (since, wait_ms)
}

async fn api_poll(State(state): State<ApiState>, req: Request) -> Response {
    let auth = match authenticate_request(&state, req.headers()) {
        Ok(device) => device,
        Err(resp) => return resp,
    };
    let (since, wait_ms) = parse_poll_params(req.uri().query());
    let remote = state.remote_approval().unwrap().clone();
    let before_seq = state
        .exec()
        .map(|exec| *exec.subscribe_events().borrow())
        .unwrap_or(0);
    let _active_guard = remote.register_active_client_with_grace(&auth.device_id);

    if let Some(exec) = state.exec() {
        let mut rx = exec.subscribe_events();
        let baseline = *rx.borrow_and_update();
        if since != 0 && before_seq <= since {
            let _ = tokio::time::timeout(Duration::from_millis(wait_ms), async {
                loop {
                    if rx.changed().await.is_err() {
                        break;
                    }
                    if !remote.is_enabled() || !remote.device_exists(&auth.device_id) {
                        break;
                    }
                    if *rx.borrow() > baseline {
                        break;
                    }
                }
            })
            .await;
        }
    }

    if !remote.is_enabled() {
        return json_response(StatusCode::NOT_FOUND, json!({"error": "not found"}));
    }
    if !remote.device_exists(&auth.device_id) {
        return json_response(StatusCode::UNAUTHORIZED, json!({"error": "device_revoked"}));
    }
    json_response(StatusCode::OK, build_state_payload(&state, Some(&auth)))
}

#[derive(Deserialize)]
struct PairRequest {
    code: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}

async fn api_pair(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = reject_if_disabled_or_bearer(&state, &parts.headers) {
        return resp;
    }
    if let Err(resp) = reject_cross_site(&parts.headers) {
        return resp;
    }
    let remote = state.remote_approval().unwrap();
    if !remote.allow_unauth_attempt() {
        record_audit(&state, "POST", "/approval/api/pair", false, None, 429, None);
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limited"}),
        );
    }
    let payload: PairRequest = match read_json_body(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let secure = session_cookie_secure(&state, &parts.headers);
    let audit = state.audit();
    match remote.redeem_pairing_code(
        &payload.code,
        payload.label.as_deref(),
        payload.platform.as_deref(),
        |secret| {
            audit.protect_secret(secret);
        },
    ) {
        Ok((device, session_secret)) => {
            let actor = format!("remote_web:{}:{}", device.device_id, device.label);
            record_audit(
                &state,
                "POST",
                "/approval/api/pair",
                true,
                Some(format!("paired {}", device.label)),
                200,
                Some(actor),
            );
            let mut resp =
                json_response(StatusCode::OK, build_state_payload(&state, Some(&device)));
            if let Ok(val) = HeaderValue::from_str(&build_session_cookie(&session_secret, secure)) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        Err(PairError::Disabled) => {
            json_response(StatusCode::NOT_FOUND, json!({"error": "not found"}))
        }
        Err(PairError::Locked(retry_after_sec)) => {
            record_audit(
                &state,
                "POST",
                "/approval/api/pair",
                false,
                Some(format!("pairing_locked:{retry_after_sec}s")),
                429,
                None,
            );
            json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": "pairing_locked",
                    "retry_after_sec": retry_after_sec,
                }),
            )
        }
        Err(PairError::InvalidCode) => {
            record_audit(
                &state,
                "POST",
                "/approval/api/pair",
                false,
                Some("invalid_code".into()),
                401,
                None,
            );
            json_response(StatusCode::UNAUTHORIZED, json!({"error": "invalid_code"}))
        }
        Err(PairError::DeviceLimit) => {
            json_response(StatusCode::CONFLICT, json!({"error": "device_limit"}))
        }
        Err(PairError::SaveFailed) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "save_failed"}),
        ),
    }
}

#[derive(Deserialize)]
struct RenameDeviceRequest {
    label: String,
}

async fn api_rename_device(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let mut device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let payload: RenameDeviceRequest = match read_json_body(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let remote = state.remote_approval().unwrap();
    match remote.rename_device_from_client(&device.device_id, &payload.label) {
        Ok(next_label) => {
            device.label = next_label;
            json_response(
                StatusCode::OK,
                json!({"ok": true, "state": build_state_payload(&state, Some(&device))}),
            )
        }
        Err(msg) => json_response(StatusCode::BAD_REQUEST, json!({"error": msg})),
    }
}

async fn api_logout(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let remote = state.remote_approval().unwrap();
    let _ = remote.revoke_device(&device.device_id);
    remote.mark_device_offline(&device.device_id);
    record_audit(
        &state,
        "POST",
        "/approval/api/logout",
        true,
        Some(format!("logout {}", device.label)),
        200,
        Some(format!("remote_web:{}:{}", device.device_id, device.label)),
    );
    let secure = session_cookie_secure(&state, &parts.headers);
    let mut resp = json_response(StatusCode::OK, json!({"ok": true}));
    if let Ok(val) = HeaderValue::from_str(&clear_session_cookie(secure)) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
struct DecideRequest {
    decision: String,
    #[serde(default)]
    pin: Option<String>,
}

fn pin_error_response(err: PinVerifyError) -> Response {
    match err {
        PinVerifyError::Missing => {
            json_response(StatusCode::FORBIDDEN, json!({"error": "pin_required"}))
        }
        PinVerifyError::Invalid => {
            json_response(StatusCode::FORBIDDEN, json!({"error": "pin_invalid"}))
        }
        PinVerifyError::Locked => json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "pin_locked"}),
        ),
    }
}

/// P6：远程高权操作的 PIN 门，一律收口。旧实现把检查写成
/// 「高权条件 && has_pin()」——未设 PIN 时整段跳过，没设 PIN 反而成了
/// 最弱状态。新口径：高权操作必须已设 PIN 且本次请求通过验证；未设
/// PIN 直接以 pin_required 拒绝，远程端只能执行低权操作。
fn require_configured_pin(
    remote: &RemoteApprovalRuntime,
    supplied: Option<&str>,
) -> Result<(), PinVerifyError> {
    if !remote.has_pin() {
        return Err(PinVerifyError::Missing);
    }
    remote.verify_pin_if_configured(supplied)
}

async fn api_decide_approval(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let payload: DecideRequest = match read_json_body(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let decision = match payload.decision.as_str() {
        "deny" => ApprovalDecision::Deny,
        "allow_once" => ApprovalDecision::AllowOnce,
        "allow_session" => ApprovalDecision::AllowSession,
        _ => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_decision",
                    "allowed": ["deny", "allow_once", "allow_session"],
                }),
            );
        }
    };
    let Some(exec) = state.exec() else {
        return json_response(StatusCode::NOT_FOUND, json!({"error": "exec_unavailable"}));
    };
    let remote = state.remote_approval().unwrap();
    let actor_label = format!("remote_web:{}:{}", device.device_id, device.label);

    if decision != ApprovalDecision::Deny {
        let Some((risk, sandboxed)) = exec.approval_risk(&id) else {
            record_audit(
                &state,
                "POST",
                "/approval/api/approvals/decide",
                true,
                Some(format!("rejected:{id}")),
                404,
                Some(actor_label),
            );
            return json_response(
                StatusCode::NOT_FOUND,
                json!({"error": "approval_not_found"}),
            );
        };
        // P6：高权批准一律过 PIN 门——Always 档、未沙箱命令，以及把
        // 单次批准放大为 4 小时目录放行的 allow_session。旧实现的条件
        // 不看 decision 类型且带 && has_pin()：allow_session 在任何 PIN
        // 状态下免检，其余两类在未设 PIN 时整体跳过。
        let high_privilege = risk == RiskTier::Always
            || !sandboxed
            || decision == ApprovalDecision::AllowSession;
        if high_privilege {
            if let Err(err) = require_configured_pin(remote, payload.pin.as_deref()) {
                record_audit(
                    &state,
                    "POST",
                    "/approval/api/approvals/decide",
                    true,
                    Some(format!("pin_failed:{id}")),
                    if err == PinVerifyError::Locked {
                        429
                    } else {
                        403
                    },
                    Some(actor_label),
                );
                return pin_error_response(err);
            }
        }
    }

    let actor = ApprovalActor::RemoteWeb {
        device_id: device.device_id.clone(),
        label: device.label.clone(),
    };
    let resolved = match exec.resolve_approval_by(&id, decision, actor) {
        Ok(v) => v,
        Err(msg) => {
            return json_response(StatusCode::TOO_MANY_REQUESTS, json!({"error": msg}));
        }
    };
    if !resolved {
        record_audit(
            &state,
            "POST",
            "/approval/api/approvals/decide",
            true,
            Some(format!("rejected:{id}")),
            404,
            Some(actor_label),
        );
        return json_response(
            StatusCode::NOT_FOUND,
            json!({"error": "approval_not_found"}),
        );
    }
    record_audit(
        &state,
        "POST",
        "/approval/api/approvals/decide",
        true,
        Some(format!("{id}:{decision:?}")),
        200,
        Some(actor_label),
    );
    json_response(
        StatusCode::OK,
        json!({"ok": true, "state": build_state_payload(&state, Some(&device))}),
    )
}

#[derive(Deserialize)]
struct TimedGrantRequest {
    token_id: String,
    tier: TimedGrantTier,
    duration_sec: u64,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    pin: Option<String>,
}

async fn api_grant_timed(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let payload: TimedGrantRequest = match read_json_body(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if !payload.confirmed {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "confirmation_required"}),
        );
    }
    if !(MIN_TIMED_GRANT_SECS..=MAX_TIMED_GRANT_SECS).contains(&payload.duration_sec) {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_duration"}),
        );
    }
    let Some(exec) = state.exec() else {
        return json_response(StatusCode::FORBIDDEN, json!({"error": "exec_disabled"}));
    };
    if !exec.is_enabled() {
        return json_response(StatusCode::FORBIDDEN, json!({"error": "exec_disabled"}));
    }
    let remote = state.remote_approval().unwrap();
    let actor_label = format!("remote_web:{}:{}", device.device_id, device.label);
    // P6：任一档定时授予（Sandbox 与 Full）一律过 PIN 门。旧实现只查
    // Full 档且带 && has_pin()：Sandbox 档在任何 PIN 状态下免检，Full
    // 档在未设 PIN 时整体跳过。不采「时长超 30 分钟才强制」的折中。
    if let Err(err) = require_configured_pin(remote, payload.pin.as_deref()) {
        record_audit(
            &state,
            "POST",
            "/approval/api/timed-grants",
            true,
            Some(format!("pin_failed:timed:{}", payload.tier.as_str())),
            if err == PinVerifyError::Locked {
                429
            } else {
                403
            },
            Some(actor_label),
        );
        return pin_error_response(err);
    }

    let actor = ApprovalActor::RemoteWeb {
        device_id: device.device_id.clone(),
        label: device.label.clone(),
    };
    match exec.grant_timed_auto_approve(
        &payload.token_id,
        payload.tier,
        payload.duration_sec,
        actor,
    ) {
        Ok(view) => {
            record_audit(
                &state,
                "POST",
                "/approval/api/timed-grants",
                true,
                Some(format!(
                    "timed_grant:{}:{}:{}s",
                    payload.token_id,
                    payload.tier.as_str(),
                    payload.duration_sec
                )),
                200,
                Some(actor_label),
            );
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "grant": view,
                    "state": build_state_payload(&state, Some(&device)),
                }),
            )
        }
        Err(msg) => json_response(StatusCode::BAD_REQUEST, json!({"error": msg})),
    }
}

#[derive(Deserialize)]
struct RevokeTimedRequest {
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default = "default_true")]
    abort_running: bool,
}

fn default_true() -> bool {
    true
}

async fn api_revoke_timed(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let payload: RevokeTimedRequest = match read_json_body(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Some(exec) = state.exec() else {
        return json_response(StatusCode::OK, json!({"ok": true}));
    };
    let actor_label = format!("remote_web:{}:{}", device.device_id, device.label);
    let actor = ApprovalActor::RemoteWeb {
        device_id: device.device_id.clone(),
        label: device.label.clone(),
    };
    match payload.token_id.as_deref() {
        Some(tid) if !tid.is_empty() => {
            exec.revoke_timed_grant(tid, payload.abort_running, actor);
        }
        _ => {
            exec.revoke_all_timed_grants(payload.abort_running, actor);
        }
    }
    record_audit(
        &state,
        "POST",
        "/approval/api/timed-grants/revoke",
        true,
        Some(format!(
            "revoke_timed:token={:?}:abort={}",
            payload.token_id, payload.abort_running
        )),
        200,
        Some(actor_label),
    );
    json_response(
        StatusCode::OK,
        json!({"ok": true, "state": build_state_payload(&state, Some(&device))}),
    )
}

#[derive(Deserialize, Default)]
struct RevokeSessionsRequest {
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default)]
    workspace_path: Option<String>,
}

async fn api_revoke_sessions(State(state): State<ApiState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let bytes = match to_bytes(body, MAX_JSON_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "payload_too_large"}),
            );
        }
    };
    // P11：与同文件其他端点对齐——空请求体按默认请求（全量撤销）处理；
    // 非空但畸形的 JSON 直接 400 invalid_json，不再像旧实现那样静默
    // 回退默认值、把一次坏请求放大成全量撤销。
    let payload: RevokeSessionsRequest = if bytes.is_empty() {
        RevokeSessionsRequest::default()
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(p) => p,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "invalid_json"}),
                );
            }
        }
    };
    let audit_detail = if let (Some(tid), Some(ws)) = (
        payload.token_id.as_deref().filter(|s| !s.is_empty()),
        payload.workspace_path.as_deref().filter(|s| !s.is_empty()),
    ) {
        if let Some(exec) = state.exec() {
            exec.revoke_session(tid, ws);
        }
        format!("revoke_session:{tid}")
    } else {
        if let Some(exec) = state.exec() {
            exec.revoke_sessions();
        }
        "revoke_all_sessions".into()
    };
    let actor_label = format!("remote_web:{}:{}", device.device_id, device.label);
    record_audit(
        &state,
        "POST",
        "/approval/api/sessions/revoke",
        true,
        Some(audit_detail),
        200,
        Some(actor_label),
    );
    json_response(
        StatusCode::OK,
        json!({"ok": true, "state": build_state_payload(&state, Some(&device))}),
    )
}

async fn api_disable_token(
    State(state): State<ApiState>,
    AxumPath(token_id): AxumPath<String>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let device = match authenticate_mutation(&state, &parts.headers) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let actor_label = format!("remote_web:{}:{}", device.device_id, device.label);
    let result = if let Some(ctrl) = state.controller() {
        ctrl.disable_agent_token_emergency(&token_id, &actor_label)
    } else if let Some(access) = state.access() {
        match access.disable_agent_token_only(&token_id) {
            Ok(Some(_)) => {
                if let Some(exec) = state.exec() {
                    exec.abort_token(&token_id, "Muse 专用令牌已被远程紧急停用");
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => Err(e),
        }
    } else {
        Err("access_unavailable".into())
    };
    match result {
        Ok(changed) => {
            record_audit(
                &state,
                "POST",
                "/approval/api/tokens/disable",
                true,
                Some(format!("disable_token:{token_id}:changed={changed}")),
                200,
                Some(actor_label),
            );
            json_response(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "changed": changed,
                    "state": build_state_payload(&state, Some(&device)),
                }),
            )
        }
        Err(msg) => json_response(StatusCode::NOT_FOUND, json!({"error": msg})),
    }
}
