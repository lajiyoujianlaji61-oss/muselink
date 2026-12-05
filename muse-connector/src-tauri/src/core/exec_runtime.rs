//! 受控命令执行运行时：异步作业、短等待直返、桌面通用审批队列、项目级会话授权与资源回收。

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::access::{ERR_NOT_AUTHORIZED, ERR_PROTECTED, Operation};
use super::access_runtime::AccessRuntime;
use super::agent_tokens::AgentPrincipal;
use super::audit::{Audit, AuditEntry, now_iso};
use super::exec_policy::{
    ExecMode, ExecRequest, RiskTier, ValidatedExec, evaluate, session_command_key, validate_request,
};
use super::token;

const MAX_CONCURRENT_RUNNING: usize = 4;
const MAX_RETAINED_JOBS: usize = 64;
const MAX_RECENT_EXECS: usize = 30;
const JOB_RETENTION: Duration = Duration::from_secs(15 * 60);
pub(crate) const APPROVAL_TTL_LOCAL_SECS: u64 = 180;
pub(crate) const APPROVAL_TTL_REMOTE_SECS: u64 = 180;
pub(crate) const MIN_TIMED_GRANT_SECS: u64 = 60;
pub(crate) const MAX_TIMED_GRANT_SECS: u64 = 24 * 60 * 60;
const SESSION_TTL: Duration = Duration::from_secs(4 * 60 * 60);
const EXPIRED_SESSION_RETENTION: Duration = Duration::from_secs(30 * 60);
const MAX_RECENT_EXPIRED_SESSIONS: usize = 16;
const MAX_STREAM_BYTES: usize = 128 * 1024;
pub(crate) const MAX_STATUS_WAIT_MS: u64 = 25_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecJobStatus {
    AwaitingApproval,
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Denied,
    Expired,
}

impl ExecJobStatus {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::TimedOut
                | Self::Cancelled
                | Self::Denied
                | Self::Expired
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimedGrantTier {
    /// 档位 2：仅自动放行沙箱内 Session 级命令（Always 与 unsandboxed 仍需人工确认）。
    Sandbox,
    /// 档位 3：限时内自动放行该令牌的全部高风险及 unsandboxed 命令（仅存内存，随时可一键收回）。
    Full,
}

impl TimedGrantTier {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalActor {
    LocalDesktop,
    RemoteWeb {
        device_id: String,
        label: String,
    },
    TimedGrant {
        tier: TimedGrantTier,
        grant_id: String,
    },
}

impl ApprovalActor {
    pub(crate) fn audit_label(&self) -> String {
        match self {
            Self::LocalDesktop => "desktop:local".to_owned(),
            Self::RemoteWeb { device_id, label } => {
                let clean_label: String =
                    label.chars().filter(|c| !c.is_control()).take(32).collect();
                if clean_label.trim().is_empty() {
                    format!("remote_web:{device_id}")
                } else {
                    format!("remote_web:{} ({device_id})", clean_label.trim())
                }
            }
            Self::TimedGrant { tier, grant_id } => {
                format!("timed_grant:{}:{grant_id}", tier.as_str())
            }
        }
    }

    pub(crate) fn client_tag(&self) -> &'static str {
        match self {
            Self::LocalDesktop => "desktop",
            Self::RemoteWeb { .. } => "remote_web",
            Self::TimedGrant { .. } => "timed_grant",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ExecApprovalHint {
    pub id: String,
    pub tier: RiskTier,
    pub risk_tags: Vec<&'static str>,
    pub expires_in_sec: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExecJobView {
    pub job_id: String,
    pub status: ExecJobStatus,
    pub sandboxed: bool,
    pub tier: RiskTier,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<ExecApprovalHint>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApprovalView {
    pub id: String,
    pub job_id: String,
    pub kind: &'static str,
    pub token_id: String,
    pub muse_name: Option<String>,
    pub previous_muse_name: Option<String>,
    pub token_note: String,
    pub token_hint: String,
    pub tier: RiskTier,
    pub allow_session: bool,
    pub root: String,
    pub cwd: String,
    pub workspace_path: String,
    pub mode: ExecMode,
    pub command: String,
    pub sandboxed: bool,
    pub risk_tags: Vec<&'static str>,
    pub reason: Option<String>,
    pub created_at: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionGrantView {
    pub token_id: String,
    pub token_label: String,
    pub workspace_path: String,
    /// 本次放行覆盖的命令身份（程序 + 子命令类别），与放行记录的键一致
    pub command_key: String,
    pub expires_at_ms: u64,
    pub expired: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TimedGrantView {
    pub grant_id: String,
    pub token_id: String,
    pub token_label: String,
    pub tier: TimedGrantTier,
    pub duration_sec: u64,
    pub created_at: String,
    pub expires_at_ms: u64,
    pub granted_by: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecentExecView {
    pub job_id: String,
    pub token_id: String,
    pub token_label: String,
    pub command: String,
    pub workspace_path: String,
    pub sandboxed: bool,
    pub tier: RiskTier,
    pub status: ExecJobStatus,
    pub exit_code: Option<i32>,
    pub approval_source: String,
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expired_at: Option<String>,
    pub updated_at: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalEvent {
    Requested,
    Drained,
    Updated,
}

#[derive(Debug)]
pub(crate) enum ExecSubmitError {
    Disabled,
    Invalid(&'static str),
    Forbidden(&'static str),
    Busy,
}

struct PendingApproval {
    view: ApprovalView,
    token_id: String,
    token_label: String,
    workspace_key: PathBuf,
    expires_at: Instant,
    validated: ValidatedExec,
    workspace_dir: PathBuf,
}

struct JobRecord {
    token_id: String,
    token_label: String,
    workspace_key: PathBuf,
    id: String,
    status: ExecJobStatus,
    sandboxed: bool,
    tier: RiskTier,
    root: String,
    cwd_rel: String,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    truncated: bool,
    duration_ms: Option<u64>,
    error: Option<String>,
    approval_id: Option<String>,
    risk_tags: Vec<&'static str>,
    approval_expires: Option<Instant>,
    updated_at: Instant,
    cancel_flag: Arc<AtomicBool>,
    done_signal: Arc<(Mutex<bool>, Condvar)>,
    state_tx: tokio::sync::watch::Sender<u64>,
}

impl JobRecord {
    fn view(&self) -> ExecJobView {
        let approval = if self.status == ExecJobStatus::AwaitingApproval {
            self.approval_id.as_ref().map(|id| ExecApprovalHint {
                id: id.clone(),
                tier: self.tier,
                risk_tags: self.risk_tags.clone(),
                expires_in_sec: self
                    .approval_expires
                    .map(|exp| exp.saturating_duration_since(Instant::now()).as_secs())
                    .unwrap_or(0),
            })
        } else {
            None
        };
        let retry_after_ms = match self.status {
            ExecJobStatus::AwaitingApproval => Some(2_000),
            ExecJobStatus::Running => Some(1_500),
            _ => None,
        };
        ExecJobView {
            job_id: self.id.clone(),
            status: self.status,
            sandboxed: self.sandboxed,
            tier: self.tier,
            exit_code: self.exit_code,
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
            truncated: self.truncated,
            duration_ms: self.duration_ms,
            error: self.error.clone(),
            retry_after_ms,
            approval,
        }
    }
}

struct SessionEntry {
    token_id: String,
    token_label: String,
    root: String,
    cwd: String,
    display_path: String,
    command_key: String,
    expires_at: Instant,
    expires_at_ms: u64,
}

struct TimedGrantEntry {
    grant_id: String,
    token_id: String,
    token_label: String,
    tier: TimedGrantTier,
    duration_sec: u64,
    created_at: String,
    expires_at: Instant,
    expires_at_ms: u64,
    granted_by: String,
}

struct ExpiredApprovalAudit {
    approval_id: String,
    job_id: String,
    root: String,
    cwd_rel: String,
    token_id: String,
    token_label: String,
    created_at: String,
    expired_at: String,
}

struct PruneOutcome {
    drained: bool,
    changed: bool,
    expired_approvals: Vec<ExpiredApprovalAudit>,
}

#[derive(Default)]
struct State {
    jobs: HashMap<String, JobRecord>,
    approvals: HashMap<String, PendingApproval>,
    /// 放行记录按（令牌、工作区、命令身份）索引：一次放行只覆盖同类命令
    sessions: HashMap<(String, PathBuf, String), SessionEntry>,
    recent_expired_sessions: VecDeque<(Instant, SessionGrantView)>,
    timed_grants: HashMap<String, TimedGrantEntry>,
    recent_execs: VecDeque<RecentExecView>,
}

impl State {
    fn running_count(&self) -> usize {
        self.jobs
            .values()
            .filter(|j| j.status == ExecJobStatus::Running)
            .count()
    }

    fn push_recent(&mut self, item: RecentExecView) {
        if let Some(existing) = self
            .recent_execs
            .iter_mut()
            .find(|r| r.job_id == item.job_id)
        {
            *existing = item;
            return;
        }
        self.recent_execs.push_front(item);
        while self.recent_execs.len() > MAX_RECENT_EXECS {
            self.recent_execs.pop_back();
        }
    }

    /// 返回清理后的状态变更与需要落盘的过期审批审计记录。
    fn prune_locked(&mut self, now: Instant) -> PruneOutcome {
        let mut drained = false;
        let mut changed = false;
        let mut expired_approvals = Vec::new();
        let had_approvals = !self.approvals.is_empty();
        let expired_ids: Vec<String> = self
            .approvals
            .iter()
            .filter(|(_, a)| a.expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_ids {
            if let Some(pending) = self.approvals.remove(&id)
                && let Some(job) = self.jobs.get_mut(&pending.view.job_id)
                && job.status == ExecJobStatus::AwaitingApproval
            {
                changed = true;
                let expired_at = now_iso();
                job.status = ExecJobStatus::Expired;
                job.error = Some("approval timed out".into());
                job.updated_at = now;
                signal_done(&job.done_signal);
                bump_state(&job.state_tx);
                self.push_recent(RecentExecView {
                    job_id: pending.view.job_id.clone(),
                    token_id: pending.token_id.clone(),
                    token_label: pending.token_label.clone(),
                    command: pending.view.command.clone(),
                    workspace_path: pending.view.workspace_path.clone(),
                    sandboxed: pending.view.sandboxed,
                    tier: pending.view.tier,
                    status: ExecJobStatus::Expired,
                    exit_code: None,
                    approval_source: "expired".into(),
                    actor: Some("expired".into()),
                    created_at: Some(pending.view.created_at.clone()),
                    expired_at: Some(expired_at.clone()),
                    updated_at: expired_at.clone(),
                });
                expired_approvals.push(ExpiredApprovalAudit {
                    approval_id: id,
                    job_id: pending.view.job_id,
                    root: pending.view.root,
                    cwd_rel: pending.view.cwd,
                    token_id: pending.token_id,
                    token_label: pending.token_label,
                    created_at: pending.view.created_at,
                    expired_at,
                });
            }
        }
        if had_approvals && self.approvals.is_empty() {
            drained = true;
        }
        let expired_session_keys: Vec<(String, PathBuf, String)> = self
            .sessions
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_session_keys {
            if let Some(entry) = self.sessions.remove(&key) {
                changed = true;
                self.recent_expired_sessions.retain(|(_, s)| {
                    !(s.token_id == entry.token_id
                        && s.workspace_path == entry.display_path
                        && s.command_key == entry.command_key)
                });
                self.recent_expired_sessions.push_front((
                    now,
                    SessionGrantView {
                        token_id: entry.token_id,
                        token_label: entry.token_label,
                        workspace_path: entry.display_path,
                        command_key: entry.command_key,
                        expires_at_ms: entry.expires_at_ms,
                        expired: true,
                    },
                ));
                while self.recent_expired_sessions.len() > MAX_RECENT_EXPIRED_SESSIONS {
                    self.recent_expired_sessions.pop_back();
                }
            }
        }
        let expired_retained_before = self.recent_expired_sessions.len();
        self.recent_expired_sessions.retain(|(recorded_at, _)| {
            now.duration_since(*recorded_at) <= EXPIRED_SESSION_RETENTION
        });
        if self.recent_expired_sessions.len() != expired_retained_before {
            changed = true;
        }
        let grants_before = self.timed_grants.len();
        self.timed_grants.retain(|_, entry| entry.expires_at > now);
        if self.timed_grants.len() != grants_before {
            changed = true;
        }

        let expired_jobs: Vec<String> = self
            .jobs
            .iter()
            .filter(|(_, j)| {
                j.status.is_terminal() && now.duration_since(j.updated_at) > JOB_RETENTION
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired_jobs {
            self.jobs.remove(&id);
        }
        while self.jobs.len() > MAX_RETAINED_JOBS {
            let oldest = self
                .jobs
                .iter()
                .filter(|(_, j)| j.status.is_terminal())
                .min_by_key(|(_, j)| j.updated_at)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    self.jobs.remove(&id);
                }
                None => break,
            }
        }
        PruneOutcome {
            drained,
            changed,
            expired_approvals,
        }
    }
}

fn signal_done(signal: &Arc<(Mutex<bool>, Condvar)>) {
    let (lock, cv) = &**signal;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cv.notify_all();
    }
}

fn bump_state(tx: &tokio::sync::watch::Sender<u64>) {
    tx.send_modify(|seq| *seq = seq.wrapping_add(1));
}

pub(crate) struct ExecRuntime {
    access: Arc<AccessRuntime>,
    temp_root: PathBuf,
    enabled: RwLock<bool>,
    approval_ttl_secs: AtomicU64,
    state: Mutex<State>,
    audit: OnceLock<AuditHandle>,
    notifier: OnceLock<Arc<dyn Fn(ApprovalEvent) + Send + Sync>>,
    events_tx: tokio::sync::watch::Sender<u64>,
}

#[derive(Clone)]
struct AuditHandle {
    audit: Arc<dyn AuditSink>,
}

pub(crate) trait AuditSink: Send + Sync {
    fn record_exec(&self, entry: AuditEntry);
    fn redact(&self, text: &str) -> String;
}

impl AuditSink for Audit {
    fn record_exec(&self, entry: AuditEntry) {
        self.record(&entry);
    }
    fn redact(&self, text: &str) -> String {
        self.redact_text(text)
    }
}

fn authorized_workspace_for(
    access: &AccessRuntime,
    principal: &AgentPrincipal,
    root: &str,
    cwd: &str,
) -> Result<(PathBuf, bool), ExecSubmitError> {
    if !principal.allows_exec() {
        return Err(ExecSubmitError::Forbidden(ERR_NOT_AUTHORIZED));
    }
    // 1) 校验工作目录归属已授权范围（至少具备 Read 权限且不能位于 protected 凭证目录内）
    let resolved = access
        .resolve_agent_file_for(principal, Operation::Read, root, cwd)
        .map_err(|err| match err {
            ERR_NOT_AUTHORIZED
            | ERR_PROTECTED
            | super::access::ERR_REPARSE
            | super::path_guard::ERR_UNKNOWN_ROOT => ExecSubmitError::Forbidden(err),
            _ => ExecSubmitError::Invalid(err),
        })?;
    if !resolved.path.is_dir() {
        return Err(ExecSubmitError::Invalid("cwd is not an existing directory"));
    }
    // 严禁将整块盘符根目录作为执行工作区（避免写受限沙箱扩到整块磁盘）
    if super::access::is_drive_root(&resolved.path) {
        return Err(ExecSubmitError::Forbidden(
            "cannot execute directly on a drive root; specify a project subfolder in cwd",
        ));
    }

    // 检查目标工作目录是否落在敏感写保护目录内（仍可触发 Tier 3 单次确认）
    let sensitive_workspace = access.is_write_protected_path(&resolved.path);
    // 若非敏感目录，还必须拥有该目录的写权限或显式授权（防止只读授权被执行绕过）
    if let Err(error) = access.resolve_agent_file_for(principal, Operation::Write, root, cwd)
        && !(sensitive_workspace && error == ERR_PROTECTED)
    {
        return Err(ExecSubmitError::Forbidden(ERR_NOT_AUTHORIZED));
    }

    Ok((resolved.path, sensitive_workspace))
}

impl ExecRuntime {
    pub(crate) fn new(home: &Path, initial_enabled: bool, access: Arc<AccessRuntime>) -> Arc<Self> {
        let (events_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            access,
            temp_root: home.join("exec-tmp"),
            enabled: RwLock::new(initial_enabled),
            approval_ttl_secs: AtomicU64::new(APPROVAL_TTL_LOCAL_SECS),
            state: Mutex::new(State::default()),
            audit: OnceLock::new(),
            notifier: OnceLock::new(),
            events_tx,
        })
    }

    pub(crate) fn set_remote_approval_ttl(&self, remote_enabled: bool) {
        self.approval_ttl_secs.store(
            if remote_enabled {
                APPROVAL_TTL_REMOTE_SECS
            } else {
                APPROVAL_TTL_LOCAL_SECS
            },
            Ordering::Release,
        );
    }

    pub(crate) fn approval_ttl(&self) -> Duration {
        Duration::from_secs(self.approval_ttl_secs.load(Ordering::Acquire))
    }

    pub(crate) fn subscribe_events(&self) -> tokio::sync::watch::Receiver<u64> {
        self.events_tx.subscribe()
    }

    pub(crate) fn bump_external_event(&self) {
        bump_state(&self.events_tx);
    }

    pub(crate) fn available(&self) -> bool {
        if !cfg!(windows) || !self.is_enabled() || !self.access.agent_ready() {
            return false;
        }
        let read = self.access.agent_roots(Operation::Read).unwrap_or_default();
        self.access
            .agent_roots(Operation::Write)
            .unwrap_or_default()
            .iter()
            .any(|(alias, path)| read.get(alias) == Some(path))
    }

    pub(crate) fn available_for(&self, principal: &AgentPrincipal) -> bool {
        cfg!(windows) && self.is_enabled() && self.access.principal_can_exec(principal)
    }

    pub(crate) fn attach_audit(&self, sink: Arc<dyn AuditSink>) {
        let _ = self.audit.set(AuditHandle { audit: sink });
    }

    pub(crate) fn attach_notifier(&self, notifier: Arc<dyn Fn(ApprovalEvent) + Send + Sync>) {
        let _ = self.notifier.set(notifier);
    }

    fn notify(&self, event: ApprovalEvent) {
        bump_state(&self.events_tx);
        if let Some(notifier) = self.notifier.get() {
            notifier(event);
        }
    }

    fn redact(&self, text: &str) -> String {
        self.audit
            .get()
            .map(|h| h.audit.redact(text))
            .unwrap_or_else(|| text.to_owned())
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_exec(
        &self,
        client: &str,
        endpoint: &str,
        root: &str,
        cwd_rel: &str,
        summary: &str,
        code: u16,
        token_id: Option<&str>,
        token_name: Option<&str>,
        actor: Option<&str>,
    ) {
        if let Some(handle) = self.audit.get() {
            let path = if cwd_rel.is_empty() {
                summary.to_owned()
            } else {
                format!("{cwd_rel} :: {summary}")
            };
            handle.audit.record_exec(AuditEntry {
                ts: now_iso(),
                client: client.to_owned(),
                method: "POST".into(),
                endpoint: Some(endpoint.to_owned()),
                authed: true,
                root: Some(root.to_owned()),
                path: Some(path),
                code,
                bytes: None,
                search_backend: None,
                search_ms: None,
                token_id: token_id.map(str::to_owned),
                token_name: token_name.map(str::to_owned),
                actor: actor.map(str::to_owned),
            });
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        *self.enabled.read().unwrap()
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        *self.enabled.write().unwrap() = enabled;
        if !enabled {
            self.abort_all("command execution disabled");
        }
    }

    fn record_expired_audits(&self, expired: Vec<ExpiredApprovalAudit>) {
        for item in expired {
            self.audit_exec(
                "system",
                "/internal/approval-expired",
                &item.root,
                &item.cwd_rel,
                &format!(
                    "approval_expired:{} (job={}, created_at={}, expired_at={})",
                    item.approval_id, item.job_id, item.created_at, item.expired_at
                ),
                408,
                Some(&item.token_id),
                Some(&item.token_label),
                Some("expired"),
            );
        }
    }

    fn finish_prune(&self, outcome: PruneOutcome) {
        self.record_expired_audits(outcome.expired_approvals);
        if outcome.drained {
            self.notify(ApprovalEvent::Drained);
        } else if outcome.changed {
            self.notify(ApprovalEvent::Updated);
        }
    }

    pub(crate) fn pending_approvals(&self) -> Vec<ApprovalView> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let mut list: Vec<ApprovalView> =
            state.approvals.values().map(|a| a.view.clone()).collect();
        drop(state);
        self.finish_prune(outcome);
        list.sort_by(|a, b| a.expires_at_ms.cmp(&b.expires_at_ms));
        list
    }

    pub(crate) fn active_sessions(&self) -> Vec<SessionGrantView> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let mut list: Vec<SessionGrantView> = state
            .sessions
            .values()
            .map(|s| SessionGrantView {
                token_id: s.token_id.clone(),
                token_label: self
                    .access
                    .principal_by_id(&s.token_id)
                    .map(|p| p.display_label())
                    .unwrap_or_else(|| s.token_label.clone()),
                workspace_path: s.display_path.clone(),
                command_key: s.command_key.clone(),
                expires_at_ms: s.expires_at_ms,
                expired: false,
            })
            .collect();
        let mut expired_list: Vec<SessionGrantView> = state
            .recent_expired_sessions
            .iter()
            .map(|(_, s)| {
                let mut view = s.clone();
                if let Some(p) = self.access.principal_by_id(&view.token_id) {
                    view.token_label = p.display_label();
                }
                view
            })
            .collect();
        drop(state);
        self.finish_prune(outcome);
        list.sort_by(|a, b| {
            a.token_label
                .cmp(&b.token_label)
                .then_with(|| a.workspace_path.cmp(&b.workspace_path))
        });
        expired_list.sort_by(|a, b| b.expires_at_ms.cmp(&a.expires_at_ms));
        list.extend(expired_list);
        list
    }

    pub(crate) fn active_timed_grants(&self) -> Vec<TimedGrantView> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let mut list: Vec<TimedGrantView> = state
            .timed_grants
            .values()
            .map(|g| TimedGrantView {
                grant_id: g.grant_id.clone(),
                token_id: g.token_id.clone(),
                token_label: self
                    .access
                    .principal_by_id(&g.token_id)
                    .map(|p| p.display_label())
                    .unwrap_or_else(|| g.token_label.clone()),
                tier: g.tier,
                duration_sec: g.duration_sec,
                created_at: g.created_at.clone(),
                expires_at_ms: g.expires_at_ms,
                granted_by: g.granted_by.clone(),
            })
            .collect();
        drop(state);
        self.finish_prune(outcome);
        list.sort_by(|a, b| a.expires_at_ms.cmp(&b.expires_at_ms));
        list
    }

    pub(crate) fn recent_executions(&self) -> Vec<RecentExecView> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let list: Vec<RecentExecView> = state.recent_execs.iter().cloned().collect();
        drop(state);
        self.finish_prune(outcome);
        list
    }

    pub(crate) fn grant_timed_auto_approve(
        &self,
        token_id: &str,
        tier: TimedGrantTier,
        duration_sec: u64,
        actor: ApprovalActor,
    ) -> Result<TimedGrantView, String> {
        if !cfg!(windows) || !self.is_enabled() {
            return Err("请先开启本机命令执行能力".into());
        }
        if !(MIN_TIMED_GRANT_SECS..=MAX_TIMED_GRANT_SECS).contains(&duration_sec) {
            return Err("限时免审批时长须在 1 分钟至 24 小时之间".into());
        }
        let Some(principal) = self.access.principal_by_id(token_id) else {
            return Err("未找到已启用的指定 Muse 专用令牌".into());
        };
        if !self.access.principal_can_exec(&principal) {
            return Err("该 Muse 令牌当前未具备命令执行权限".into());
        }
        let now = Instant::now();
        let delta = Duration::from_secs(duration_sec);
        let grant_id = format!("tmg_{}", &token::generate()[..16]);
        let token_label = principal.display_label();
        let created_at = now_iso();
        let expires_at = now + delta;
        let expires_at_ms = epoch_ms_after(delta);
        let granted_by = actor.audit_label();
        let view = TimedGrantView {
            grant_id: grant_id.clone(),
            token_id: principal.token_id.clone(),
            token_label: token_label.clone(),
            tier,
            duration_sec,
            created_at: created_at.clone(),
            expires_at_ms,
            granted_by: granted_by.clone(),
        };
        let expired_audits = {
            let mut state = self.state.lock().unwrap();
            let outcome = state.prune_locked(now);
            state.timed_grants.insert(
                principal.token_id.clone(),
                TimedGrantEntry {
                    grant_id,
                    token_id: principal.token_id.clone(),
                    token_label: token_label.clone(),
                    tier,
                    duration_sec,
                    created_at,
                    expires_at,
                    expires_at_ms,
                    granted_by: granted_by.clone(),
                },
            );
            outcome.expired_approvals
        };
        self.record_expired_audits(expired_audits);
        self.audit_exec(
            actor.client_tag(),
            "/internal/timed-grant",
            "",
            "",
            &format!(
                "timed_grant_enabled ({}, {}s, grant={})",
                tier.as_str(),
                duration_sec,
                view.grant_id
            ),
            200,
            Some(&principal.token_id),
            Some(&token_label),
            Some(&granted_by),
        );
        self.notify(ApprovalEvent::Updated);
        Ok(view)
    }

    pub(crate) fn revoke_timed_grant(
        &self,
        token_id: &str,
        abort_running: bool,
        actor: ApprovalActor,
    ) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(now);
        let removed = state.timed_grants.remove(token_id);
        let mut aborted_jobs = 0usize;
        if abort_running {
            for job in state.jobs.values_mut() {
                if job.token_id == token_id && job.status == ExecJobStatus::Running {
                    aborted_jobs += 1;
                    job.cancel_flag.store(true, Ordering::Release);
                    job.status = ExecJobStatus::Cancelled;
                    job.error = Some("timed auto-approve revoked".into());
                    job.updated_at = now;
                    signal_done(&job.done_signal);
                    bump_state(&job.state_tx);
                }
            }
        }
        drop(state);
        self.record_expired_audits(outcome.expired_approvals);
        if let Some(entry) = removed {
            let actor_label = actor.audit_label();
            self.audit_exec(
                actor.client_tag(),
                "/internal/timed-grant",
                "",
                "",
                &format!(
                    "timed_grant_revoked ({}, grant={}, aborted_running={})",
                    entry.tier.as_str(),
                    entry.grant_id,
                    aborted_jobs
                ),
                200,
                Some(&entry.token_id),
                Some(&entry.token_label),
                Some(&actor_label),
            );
            self.notify(ApprovalEvent::Updated);
            return true;
        }
        if aborted_jobs > 0 {
            self.notify(ApprovalEvent::Updated);
            return true;
        }
        false
    }

    pub(crate) fn revoke_all_timed_grants(
        &self,
        abort_running: bool,
        actor: ApprovalActor,
    ) -> usize {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(now);
        let removed: Vec<TimedGrantEntry> = state.timed_grants.drain().map(|(_, v)| v).collect();
        let mut aborted_jobs = 0usize;
        if abort_running {
            for job in state.jobs.values_mut() {
                if job.status == ExecJobStatus::Running {
                    aborted_jobs += 1;
                    job.cancel_flag.store(true, Ordering::Release);
                    job.status = ExecJobStatus::Cancelled;
                    job.error = Some("timed auto-approve revoked".into());
                    job.updated_at = now;
                    signal_done(&job.done_signal);
                    bump_state(&job.state_tx);
                }
            }
        }
        drop(state);
        self.record_expired_audits(outcome.expired_approvals);
        let actor_label = actor.audit_label();
        for entry in &removed {
            self.audit_exec(
                actor.client_tag(),
                "/internal/timed-grant",
                "",
                "",
                &format!(
                    "timed_grant_revoked ({}, grant={}, aborted_running={})",
                    entry.tier.as_str(),
                    entry.grant_id,
                    aborted_jobs
                ),
                200,
                Some(&entry.token_id),
                Some(&entry.token_label),
                Some(&actor_label),
            );
        }
        if !removed.is_empty() || aborted_jobs > 0 {
            self.notify(ApprovalEvent::Updated);
        }
        removed.len()
    }

    pub(crate) fn revoke_sessions(&self) {
        let mut state = self.state.lock().unwrap();
        state.sessions.clear();
        state.recent_expired_sessions.clear();
        drop(state);
        self.notify(ApprovalEvent::Updated);
    }

    pub(crate) fn revoke_session(&self, token_id: &str, workspace_path: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        let before = state.sessions.len();
        let expired_before = state.recent_expired_sessions.len();
        state.sessions.retain(|_, entry| {
            !(entry.token_id == token_id && entry.display_path == workspace_path)
        });
        state.recent_expired_sessions.retain(|(_, entry)| {
            !(entry.token_id == token_id && entry.workspace_path == workspace_path)
        });
        let removed =
            state.sessions.len() != before || state.recent_expired_sessions.len() != expired_before;
        drop(state);
        if removed {
            self.notify(ApprovalEvent::Updated);
        }
        removed
    }

    pub(crate) fn reconcile_access(&self) {
        let valid = |token_id: &str, root: &str, cwd: &str, key: &Path| {
            let Some(principal) = self.access.principal_by_id(token_id) else {
                return false;
            };
            authorized_workspace_for(&self.access, &principal, root, cwd)
                .is_ok_and(|(path, _)| normalize_workspace_key(&path) == key)
        };
        let mut state = self.state.lock().unwrap();
        let had_approvals = !state.approvals.is_empty();
        let count = state.sessions.len();
        state
            .sessions
            .retain(|(token_id, key, _), session| {
                valid(token_id, &session.root, &session.cwd, key)
            });
        let sessions_changed = count != state.sessions.len();
        let grants_before = state.timed_grants.len();
        state.timed_grants.retain(|token_id, _| {
            self.access
                .principal_by_id(token_id)
                .is_some_and(|p| self.access.principal_can_exec(&p))
        });
        let grants_changed = grants_before != state.timed_grants.len();
        let mut revoked = Vec::new();
        for job in state
            .jobs
            .values_mut()
            .filter(|job| !job.status.is_terminal())
        {
            if valid(&job.token_id, &job.root, &job.cwd_rel, &job.workspace_key) {
                continue;
            }
            job.cancel_flag.store(true, Ordering::Release);
            job.status = if job.status == ExecJobStatus::AwaitingApproval {
                ExecJobStatus::Denied
            } else {
                ExecJobStatus::Cancelled
            };
            job.error = Some("file access changed".into());
            job.updated_at = Instant::now();
            job.approval_expires = None;
            revoked.push((
                job.approval_id.take(),
                job.root.clone(),
                job.cwd_rel.clone(),
                job.id.clone(),
                job.token_id.clone(),
                job.token_label.clone(),
            ));
            signal_done(&job.done_signal);
            bump_state(&job.state_tx);
        }
        for (id, _, _, _, _, _) in &revoked {
            if let Some(id) = id {
                state.approvals.remove(id);
            }
        }
        let drained = had_approvals && state.approvals.is_empty();
        drop(state);
        if sessions_changed || grants_changed || !revoked.is_empty() {
            self.notify(if drained {
                ApprovalEvent::Drained
            } else {
                ApprovalEvent::Updated
            });
        }
        let local_actor = ApprovalActor::LocalDesktop.audit_label();
        for (_, root, cwd, id, token_id, token_label) in revoked {
            self.audit_exec(
                "desktop",
                "/agent/v1/exec",
                &root,
                &cwd,
                &format!("{id}: file access changed"),
                403,
                Some(&token_id),
                Some(&token_label),
                Some(&local_actor),
            );
        }
    }

    pub(crate) fn abort_token(&self, token_id: &str, reason: &str) {
        let mut state = self.state.lock().unwrap();
        let had_approvals = !state.approvals.is_empty();
        let sessions_before = state.sessions.len();
        let expired_sessions_before = state.recent_expired_sessions.len();
        state.sessions.retain(|(tid, _, _), _| tid != token_id);
        state
            .recent_expired_sessions
            .retain(|(_, s)| s.token_id != token_id);
        let sessions_changed = state.sessions.len() != sessions_before
            || state.recent_expired_sessions.len() != expired_sessions_before;
        let grants_changed = state.timed_grants.remove(token_id).is_some();
        state.approvals.retain(|_, a| a.token_id != token_id);
        let now = Instant::now();
        let mut aborted_any = false;
        for job in state.jobs.values_mut() {
            if job.token_id == token_id && !job.status.is_terminal() {
                aborted_any = true;
                job.cancel_flag.store(true, Ordering::Release);
                job.status = if job.status == ExecJobStatus::AwaitingApproval {
                    ExecJobStatus::Denied
                } else {
                    ExecJobStatus::Cancelled
                };
                job.error = Some(reason.to_owned());
                job.updated_at = now;
                job.approval_id = None;
                job.approval_expires = None;
                signal_done(&job.done_signal);
                bump_state(&job.state_tx);
            }
        }
        let drained = had_approvals && state.approvals.is_empty();
        drop(state);
        if drained {
            self.notify(ApprovalEvent::Drained);
        } else if sessions_changed || grants_changed || aborted_any {
            self.notify(ApprovalEvent::Updated);
        }
    }

    pub(crate) fn abort_all(&self, reason: &str) {
        let mut state = self.state.lock().unwrap();
        let had_approvals = !state.approvals.is_empty();
        state.approvals.clear();
        state.sessions.clear();
        state.recent_expired_sessions.clear();
        state.timed_grants.clear();
        let now = Instant::now();
        for job in state.jobs.values_mut() {
            if !job.status.is_terminal() {
                job.cancel_flag.store(true, Ordering::Release);
                job.status = if job.status == ExecJobStatus::AwaitingApproval {
                    ExecJobStatus::Denied
                } else {
                    ExecJobStatus::Cancelled
                };
                job.error = Some(reason.to_owned());
                job.updated_at = now;
                signal_done(&job.done_signal);
                bump_state(&job.state_tx);
            }
        }
        drop(state);
        if had_approvals {
            self.notify(ApprovalEvent::Drained);
        } else {
            self.notify(ApprovalEvent::Updated);
        }
        let _ = std::fs::remove_dir_all(&self.temp_root);
    }

    pub(crate) fn submit(
        self: &Arc<Self>,
        principal: &AgentPrincipal,
        request: ExecRequest,
        guard: std::sync::RwLockReadGuard<'_, ()>,
        client: &str,
    ) -> Result<(u16, ExecJobView), ExecSubmitError> {
        if !cfg!(windows) || !self.is_enabled() {
            return Err(ExecSubmitError::Disabled);
        }
        if !principal.allows_exec() {
            return Err(ExecSubmitError::Forbidden(ERR_NOT_AUTHORIZED));
        }
        if !self.access.principal_can_exec(principal) {
            return Err(ExecSubmitError::Disabled);
        }
        let validated = validate_request(request).map_err(ExecSubmitError::Invalid)?;

        let (workspace_dir, sensitive_workspace) =
            authorized_workspace_for(&self.access, principal, &validated.root, &validated.cwd_rel)?;
        let verdict = evaluate(&validated, sensitive_workspace);
        let workspace_key = normalize_workspace_key(&workspace_dir);
        let session_key = (
            principal.token_id.clone(),
            workspace_key.clone(),
            session_command_key(&validated),
        );
        let token_label = principal.display_label();
        let now = Instant::now();

        let job_id = format!("job_{}", &token::generate()[..20]);
        let done_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (state_tx, _) = tokio::sync::watch::channel(0u64);

        enum AutoDecision {
            NeedsApproval,
            Auto(&'static str, Option<String>),
        }

        let auto_decision = {
            let mut state = self.state.lock().unwrap();
            let outcome = state.prune_locked(now);
            if outcome.drained || outcome.changed || !outcome.expired_approvals.is_empty() {
                drop(state);
                self.finish_prune(outcome);
                state = self.state.lock().unwrap();
            }
            if state.running_count() >= MAX_CONCURRENT_RUNNING {
                return Err(ExecSubmitError::Busy);
            }
            match verdict.tier {
                RiskTier::Auto => AutoDecision::Auto("auto", None),
                RiskTier::Session => {
                    if state
                        .sessions
                        .get(&session_key)
                        .is_some_and(|s| s.expires_at > now)
                    {
                        AutoDecision::Auto("session", None)
                    } else if let Some(grant) = state
                        .timed_grants
                        .get(&principal.token_id)
                        .filter(|g| g.expires_at > now)
                    {
                        match grant.tier {
                            TimedGrantTier::Sandbox
                                if !validated.unsandboxed && !sensitive_workspace =>
                            {
                                let actor = ApprovalActor::TimedGrant {
                                    tier: grant.tier,
                                    grant_id: grant.grant_id.clone(),
                                }
                                .audit_label();
                                AutoDecision::Auto("timed_sandbox", Some(actor))
                            }
                            TimedGrantTier::Full => {
                                let actor = ApprovalActor::TimedGrant {
                                    tier: grant.tier,
                                    grant_id: grant.grant_id.clone(),
                                }
                                .audit_label();
                                AutoDecision::Auto("timed_full", Some(actor))
                            }
                            _ => AutoDecision::NeedsApproval,
                        }
                    } else {
                        AutoDecision::NeedsApproval
                    }
                }
                RiskTier::Always => {
                    if let Some(grant) = state
                        .timed_grants
                        .get(&principal.token_id)
                        .filter(|g| g.expires_at > now && g.tier == TimedGrantTier::Full)
                    {
                        let actor = ApprovalActor::TimedGrant {
                            tier: grant.tier,
                            grant_id: grant.grant_id.clone(),
                        }
                        .audit_label();
                        AutoDecision::Auto("timed_full", Some(actor))
                    } else {
                        AutoDecision::NeedsApproval
                    }
                }
            }
        };

        let workspace_display = display_clean_path(&workspace_dir);
        let (approval_source, auto_actor) = match auto_decision {
            AutoDecision::NeedsApproval => {
                let approval_id = format!("apr_{}", &token::generate()[..20]);
                let ttl = self.approval_ttl();
                let expires_at = now + ttl;
                let expires_at_ms = epoch_ms_after(ttl);
                let view = ApprovalView {
                    id: approval_id.clone(),
                    job_id: job_id.clone(),
                    kind: "exec",
                    token_id: principal.token_id.clone(),
                    muse_name: principal.muse_name.clone(),
                    previous_muse_name: principal.previous_muse_name.clone(),
                    token_note: principal.note.clone(),
                    token_hint: principal.token_hint.clone(),
                    tier: verdict.tier,
                    allow_session: verdict.allow_session,
                    root: validated.root.clone(),
                    cwd: validated.cwd_rel.clone(),
                    workspace_path: workspace_display,
                    mode: validated.mode,
                    command: verdict.display_command.clone(),
                    sandboxed: !validated.unsandboxed,
                    risk_tags: verdict.risk_tags.clone(),
                    reason: validated.reason.clone(),
                    created_at: now_iso(),
                    expires_at_ms,
                };
                let record = JobRecord {
                    token_id: principal.token_id.clone(),
                    token_label: token_label.clone(),
                    workspace_key: workspace_key.clone(),
                    id: job_id.clone(),
                    status: ExecJobStatus::AwaitingApproval,
                    sandboxed: !validated.unsandboxed,
                    tier: verdict.tier,
                    root: validated.root.clone(),
                    cwd_rel: validated.cwd_rel.clone(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    duration_ms: None,
                    error: None,
                    approval_id: Some(approval_id.clone()),
                    risk_tags: verdict.risk_tags.clone(),
                    approval_expires: Some(expires_at),
                    updated_at: now,
                    cancel_flag,
                    done_signal,
                    state_tx,
                };
                let job_view = record.view();
                let audit_root = validated.root.clone();
                let audit_cwd = validated.cwd_rel.clone();
                {
                    let mut state = self.state.lock().unwrap();
                    state.jobs.insert(job_id.clone(), record);
                    state.approvals.insert(
                        approval_id,
                        PendingApproval {
                            view,
                            token_id: principal.token_id.clone(),
                            token_label: token_label.clone(),
                            workspace_key,
                            expires_at,
                            validated,
                            workspace_dir,
                        },
                    );
                }
                self.audit_exec(
                    client,
                    "/agent/v1/exec",
                    &audit_root,
                    &audit_cwd,
                    &format!(
                        "awaiting_approval ({}): {}",
                        job_view.job_id, verdict.display_command
                    ),
                    202,
                    Some(&principal.token_id),
                    Some(&token_label),
                    None,
                );
                self.notify(ApprovalEvent::Requested);
                return Ok((202, job_view));
            }
            AutoDecision::Auto(source, actor) => (source, actor),
        };

        // 自动放行（Tier 1、命中本会话已允许项目，或命中限时免审批窗口）
        let display_command = verdict.display_command.clone();
        let record = JobRecord {
            token_id: principal.token_id.clone(),
            token_label: token_label.clone(),
            workspace_key: workspace_key.clone(),
            id: job_id.clone(),
            status: ExecJobStatus::Running,
            sandboxed: !validated.unsandboxed,
            tier: verdict.tier,
            root: validated.root.clone(),
            cwd_rel: validated.cwd_rel.clone(),
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: None,
            error: None,
            approval_id: None,
            risk_tags: verdict.risk_tags.clone(),
            approval_expires: None,
            updated_at: now,
            cancel_flag: cancel_flag.clone(),
            done_signal: done_signal.clone(),
            state_tx,
        };
        {
            let mut state = self.state.lock().unwrap();
            state.jobs.insert(job_id.clone(), record);
            let ts = now_iso();
            state.push_recent(RecentExecView {
                job_id: job_id.clone(),
                token_id: principal.token_id.clone(),
                token_label: token_label.clone(),
                command: display_command.clone(),
                workspace_path: workspace_display.clone(),
                sandboxed: !validated.unsandboxed,
                tier: verdict.tier,
                status: ExecJobStatus::Running,
                exit_code: None,
                approval_source: approval_source.to_owned(),
                actor: auto_actor.clone(),
                created_at: Some(ts.clone()),
                expired_at: None,
                updated_at: ts,
            });
        }
        let wait_ms = validated.wait_ms;
        self.spawn_worker(
            job_id.clone(),
            principal.token_id.clone(),
            token_label,
            validated,
            workspace_dir,
            workspace_display,
            display_command,
            verdict.tier,
            cancel_flag,
            done_signal.clone(),
            client.to_owned(),
            approval_source,
            auto_actor,
        );
        self.bump_external_event();

        drop(guard);
        // 短等待：快命令在 wait_ms 内完成可直接 200 返回结果，避免二次轮询
        if wait_ms > 0 {
            let (lock, cv) = &*done_signal;
            if let Ok(guard) = lock.lock() {
                let _ = cv.wait_timeout_while(guard, Duration::from_millis(wait_ms), |done| !*done);
            }
        }

        let view = self.get_job_for(&principal.token_id, &job_id).unwrap();
        let status_code = if view.status.is_terminal() { 200 } else { 202 };
        Ok((status_code, view))
    }

    pub(crate) fn approval_risk(&self, approval_id: &str) -> Option<(RiskTier, bool)> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let res = state
            .approvals
            .get(approval_id)
            .map(|p| (p.view.tier, p.view.sandboxed));
        drop(state);
        self.finish_prune(outcome);
        res
    }

    pub(crate) fn resolve_approval(
        self: &Arc<Self>,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<bool, String> {
        self.resolve_approval_by(approval_id, decision, ApprovalActor::LocalDesktop)
    }

    pub(crate) fn resolve_approval_by(
        self: &Arc<Self>,
        approval_id: &str,
        decision: ApprovalDecision,
        actor: ApprovalActor,
    ) -> Result<bool, String> {
        let now = Instant::now();
        let _guard = self.access.legacy_requests.read().unwrap();
        self.reconcile_access();
        let actor_label = actor.audit_label();
        let actor_client = actor.client_tag();
        let (pending, remaining_approvals, expired_audits) = {
            let mut state = self.state.lock().unwrap();
            let outcome = state.prune_locked(now);
            let Some(pending) = state.approvals.remove(approval_id) else {
                drop(state);
                self.finish_prune(outcome);
                return Ok(false);
            };
            let remaining = state.approvals.len();
            match decision {
                ApprovalDecision::Deny => {
                    if let Some(job) = state.jobs.get_mut(&pending.view.job_id) {
                        job.status = ExecJobStatus::Denied;
                        job.error = Some("denied by user".into());
                        job.updated_at = now;
                        signal_done(&job.done_signal);
                        bump_state(&job.state_tx);
                    }
                    state.push_recent(RecentExecView {
                        job_id: pending.view.job_id.clone(),
                        token_id: pending.token_id.clone(),
                        token_label: pending.token_label.clone(),
                        command: pending.view.command.clone(),
                        workspace_path: pending.view.workspace_path.clone(),
                        sandboxed: pending.view.sandboxed,
                        tier: pending.view.tier,
                        status: ExecJobStatus::Denied,
                        exit_code: None,
                        approval_source: "denied".into(),
                        actor: Some(actor_label.clone()),
                        created_at: Some(pending.view.created_at.clone()),
                        expired_at: None,
                        updated_at: now_iso(),
                    });
                    (Some((pending, None)), remaining, outcome.expired_approvals)
                }
                ApprovalDecision::AllowOnce | ApprovalDecision::AllowSession => {
                    if state.running_count() >= MAX_CONCURRENT_RUNNING {
                        if let Some(job) = state.jobs.get_mut(&pending.view.job_id) {
                            job.status = ExecJobStatus::Failed;
                            job.error = Some("too many running commands".into());
                            job.updated_at = now;
                            signal_done(&job.done_signal);
                            bump_state(&job.state_tx);
                        }
                        drop(state);
                        self.record_expired_audits(outcome.expired_approvals);
                        return Err("当前运行中的命令数量已达上限，请稍后重试".into());
                    }
                    if decision == ApprovalDecision::AllowSession && pending.view.allow_session {
                        state.recent_expired_sessions.retain(|(_, s)| {
                            !(s.token_id == pending.token_id
                                && s.workspace_path == pending.view.workspace_path
                                && s.command_key == session_command_key(&pending.validated))
                        });
                        state.sessions.insert(
                            (
                                pending.token_id.clone(),
                                pending.workspace_key.clone(),
                                session_command_key(&pending.validated),
                            ),
                            SessionEntry {
                                token_id: pending.token_id.clone(),
                                token_label: pending.token_label.clone(),
                                root: pending.view.root.clone(),
                                cwd: pending.view.cwd.clone(),
                                display_path: pending.view.workspace_path.clone(),
                                command_key: session_command_key(&pending.validated),
                                expires_at: now + SESSION_TTL,
                                expires_at_ms: epoch_ms_after(SESSION_TTL),
                            },
                        );
                    }
                    let worker_ctx = state.jobs.get_mut(&pending.view.job_id).map(|job| {
                        job.status = ExecJobStatus::Running;
                        job.approval_id = None;
                        job.approval_expires = None;
                        job.updated_at = now;
                        bump_state(&job.state_tx);
                        (job.cancel_flag.clone(), job.done_signal.clone())
                    });
                    let how = if decision == ApprovalDecision::AllowSession
                        && pending.view.allow_session
                    {
                        "approved_session"
                    } else {
                        "approved_once"
                    };
                    state.push_recent(RecentExecView {
                        job_id: pending.view.job_id.clone(),
                        token_id: pending.token_id.clone(),
                        token_label: pending.token_label.clone(),
                        command: pending.view.command.clone(),
                        workspace_path: pending.view.workspace_path.clone(),
                        sandboxed: pending.view.sandboxed,
                        tier: pending.view.tier,
                        status: ExecJobStatus::Running,
                        exit_code: None,
                        approval_source: how.into(),
                        actor: Some(actor_label.clone()),
                        created_at: Some(pending.view.created_at.clone()),
                        expired_at: None,
                        updated_at: now_iso(),
                    });
                    (
                        Some((pending, worker_ctx)),
                        remaining,
                        outcome.expired_approvals,
                    )
                }
            }
        };
        self.record_expired_audits(expired_audits);

        if let Some((pending, worker_ctx)) = pending {
            if let Some((cancel_flag, done_signal)) = worker_ctx {
                let how =
                    if decision == ApprovalDecision::AllowSession && pending.view.allow_session {
                        "approved_session"
                    } else {
                        "approved_once"
                    };
                self.spawn_worker(
                    pending.view.job_id.clone(),
                    pending.token_id,
                    pending.token_label,
                    pending.validated,
                    pending.workspace_dir,
                    pending.view.workspace_path,
                    pending.view.command,
                    pending.view.tier,
                    cancel_flag,
                    done_signal,
                    actor_client.into(),
                    how,
                    Some(actor_label),
                );
            } else {
                self.audit_exec(
                    actor_client,
                    "/agent/v1/exec",
                    &pending.view.root,
                    &pending.view.cwd,
                    &format!("denied: {}", pending.view.command),
                    403,
                    Some(&pending.token_id),
                    Some(&pending.token_label),
                    Some(&actor_label),
                );
            }
        }

        if remaining_approvals == 0 {
            self.notify(ApprovalEvent::Drained);
        } else {
            self.notify(ApprovalEvent::Updated);
        }
        Ok(true)
    }

    pub(crate) fn get_job_for(&self, token_id: &str, job_id: &str) -> Option<ExecJobView> {
        self.get_job_with_expiry_for(token_id, job_id)
            .map(|(view, _)| view)
    }

    pub(crate) fn get_job_with_expiry_for(
        &self,
        token_id: &str,
        job_id: &str,
    ) -> Option<(ExecJobView, Option<Instant>)> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let result = state
            .jobs
            .get(job_id)
            .filter(|job| job.token_id == token_id)
            .map(|job| (job.view(), job.approval_expires));
        drop(state);
        self.finish_prune(outcome);
        result
    }

    pub(crate) fn subscribe_job_for(
        &self,
        token_id: &str,
        job_id: &str,
    ) -> Option<(
        ExecJobView,
        tokio::sync::watch::Receiver<u64>,
        Option<Instant>,
    )> {
        let mut state = self.state.lock().unwrap();
        let outcome = state.prune_locked(Instant::now());
        let result = state
            .jobs
            .get(job_id)
            .filter(|job| job.token_id == token_id)
            .map(|job| {
                let mut rx = job.state_tx.subscribe();
                let _ = rx.borrow_and_update();
                (job.view(), rx, job.approval_expires)
            });
        drop(state);
        self.finish_prune(outcome);
        result
    }

    pub(crate) fn cancel_job_for(&self, token_id: &str, job_id: &str) -> Option<ExecJobView> {
        let mut guard = self.state.lock().unwrap();
        let now = Instant::now();
        let mut outcome = guard.prune_locked(now);
        let state = &mut *guard;
        let Some(job) = state
            .jobs
            .get_mut(job_id)
            .filter(|job| job.token_id == token_id)
        else {
            drop(guard);
            self.finish_prune(outcome);
            return None;
        };
        if job.status == ExecJobStatus::AwaitingApproval {
            if let Some(apr_id) = job.approval_id.take() {
                state.approvals.remove(&apr_id);
                if state.approvals.is_empty() {
                    outcome.drained = true;
                }
            }
            job.status = ExecJobStatus::Cancelled;
            job.error = Some("cancelled".into());
            job.updated_at = now;
            signal_done(&job.done_signal);
            bump_state(&job.state_tx);
        } else if job.status == ExecJobStatus::Running {
            job.cancel_flag.store(true, Ordering::Release);
            job.status = ExecJobStatus::Cancelled;
            job.error = Some("cancelled".into());
            job.updated_at = now;
            signal_done(&job.done_signal);
            bump_state(&job.state_tx);
        }
        let view = job.view();
        drop(guard);
        self.finish_prune(outcome);
        Some(view)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_worker(
        self: &Arc<Self>,
        job_id: String,
        token_id: String,
        token_label: String,
        validated: ValidatedExec,
        workspace_dir: PathBuf,
        workspace_display: String,
        display_command: String,
        tier: RiskTier,
        cancel_flag: Arc<AtomicBool>,
        done_signal: Arc<(Mutex<bool>, Condvar)>,
        client: String,
        approval_source: &'static str,
        actor: Option<String>,
    ) {
        let runtime = Arc::clone(self);
        std::thread::spawn(move || {
            let started = Instant::now();
            let job_temp = runtime.temp_root.join(&job_id);
            let outcome = run_process(
                &runtime.access,
                &token_id,
                &validated,
                &workspace_dir,
                &job_temp,
                &cancel_flag,
                Duration::from_secs(validated.timeout_sec),
            );
            let _ = std::fs::remove_dir_all(&job_temp);
            let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

            let (
                final_status,
                exit_code,
                stdout,
                stderr,
                truncated,
                error,
                audit_code,
                display_cmd,
            ) = match outcome {
                Ok(res) => {
                    let status = if res.cancelled {
                        ExecJobStatus::Cancelled
                    } else if res.timed_out {
                        ExecJobStatus::TimedOut
                    } else {
                        ExecJobStatus::Completed
                    };
                    let err = if res.timed_out {
                        Some("command timed out and was terminated".into())
                    } else if res.cancelled {
                        Some("cancelled".into())
                    } else {
                        None
                    };
                    (
                        status,
                        res.exit_code,
                        runtime.redact(&res.stdout),
                        runtime.redact(&res.stderr),
                        res.truncated,
                        err,
                        if status == ExecJobStatus::Completed {
                            200
                        } else {
                            408
                        },
                        res.display_cmd,
                    )
                }
                Err(msg) => (
                    ExecJobStatus::Failed,
                    None,
                    String::new(),
                    String::new(),
                    false,
                    Some(runtime.redact(&msg)),
                    500,
                    validated.program.clone(),
                ),
            };

            let (root, cwd_rel, effective_status) = {
                let mut state = runtime.state.lock().unwrap();
                let (root, cwd_rel, effective_status) =
                    if let Some(job) = state.jobs.get_mut(&job_id) {
                        if job.status != ExecJobStatus::Cancelled {
                            job.status = final_status;
                        }
                        let effective = job.status;
                        job.exit_code = exit_code;
                        job.stdout = stdout;
                        job.stderr = stderr;
                        job.truncated = truncated;
                        job.duration_ms = Some(elapsed_ms);
                        if job.error.is_none() {
                            job.error = error;
                        }
                        job.updated_at = Instant::now();
                        signal_done(&job.done_signal);
                        bump_state(&job.state_tx);
                        (job.root.clone(), job.cwd_rel.clone(), effective)
                    } else {
                        signal_done(&done_signal);
                        (
                            validated.root.clone(),
                            validated.cwd_rel.clone(),
                            final_status,
                        )
                    };
                let prev_created = state
                    .recent_execs
                    .iter()
                    .find(|r| r.job_id == job_id)
                    .and_then(|r| r.created_at.clone());
                state.push_recent(RecentExecView {
                    job_id: job_id.clone(),
                    token_id: token_id.clone(),
                    token_label: token_label.clone(),
                    command: display_command,
                    workspace_path: workspace_display,
                    sandboxed: !validated.unsandboxed,
                    tier,
                    status: effective_status,
                    exit_code,
                    approval_source: approval_source.to_owned(),
                    actor: actor.clone(),
                    created_at: prev_created,
                    expired_at: None,
                    updated_at: now_iso(),
                });
                (root, cwd_rel, effective_status)
            };

            runtime.audit_exec(
                &client,
                "/agent/v1/exec",
                &root,
                &cwd_rel,
                &format!(
                    "[{approval_source}] {display_cmd} -> {:?} (code={:?}, {}ms)",
                    effective_status, exit_code, elapsed_ms
                ),
                audit_code,
                Some(&token_id),
                Some(&token_label),
                actor.as_deref(),
            );
            runtime.bump_external_event();
        });
    }
}

struct ProcessOutcome {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    truncated: bool,
    timed_out: bool,
    cancelled: bool,
    display_cmd: String,
}

#[cfg(windows)]
fn run_process(
    access: &AccessRuntime,
    token_id: &str,
    req: &ValidatedExec,
    workspace_dir: &Path,
    job_temp: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<ProcessOutcome, String> {
    use super::job::JobLimits;
    use super::sandbox::{
        DEFAULT_EXEC_MAX_PROCESSES, DEFAULT_EXEC_MEMORY_BYTES, SpawnConfig, build_windows_cmdline,
        quote_windows_arg, resolve_program, spawn, strip_verbatim, system_executable,
    };

    let (application, command_line, display_cmd) = match req.mode {
        ExecMode::Direct => {
            let (resolved_exe, is_batch) = resolve_program(&req.program)
                .ok_or_else(|| format!("program not found in PATH: {}", req.program))?;
            if is_batch {
                // 对 .cmd/.bat（如 pnpm.cmd/npm.cmd）拒绝危险 cmd 元字符，防止参数逃逸为多条命令
                for arg in &req.args {
                    if arg
                        .chars()
                        .any(|c| matches!(c, '&' | '|' | '<' | '>' | '^' | '%' | '!'))
                    {
                        return Err(
                            "batch tool argument contains shell metacharacters; use powershell or cmd mode"
                                .into(),
                        );
                    }
                }
                let cmd_exe = system_executable(r"System32\cmd.exe")
                    .map_err(|e| format!("cmd.exe unavailable: {e}"))?;
                let inner = build_windows_cmdline(&strip_verbatim(&resolved_exe), &req.args);
                let line = format!(
                    "{} /d /s /c \"{}\"",
                    quote_windows_arg(&strip_verbatim(&cmd_exe)),
                    inner
                );
                (
                    cmd_exe,
                    line,
                    format!("{} {}", req.program, req.args.join(" ")),
                )
            } else {
                let line = build_windows_cmdline(&strip_verbatim(&resolved_exe), &req.args);
                (
                    resolved_exe,
                    line,
                    format!("{} {}", req.program, req.args.join(" ")),
                )
            }
        }
        ExecMode::Powershell => {
            let ps_exe = system_executable(r"System32\WindowsPowerShell\v1.0\powershell.exe")
                .map_err(|e| format!("powershell.exe unavailable: {e}"))?;
            let script = req.command.as_deref().unwrap_or_default();
            let line = build_windows_cmdline(
                &strip_verbatim(&ps_exe),
                &[
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-Command".into(),
                    script.to_owned(),
                ],
            );
            (ps_exe, line, format!("powershell: {script}"))
        }
        ExecMode::Cmd => {
            let cmd_exe = system_executable(r"System32\cmd.exe")
                .map_err(|e| format!("cmd.exe unavailable: {e}"))?;
            let script = req.command.as_deref().unwrap_or_default();
            let line = format!(
                "{} /d /s /c \"{}\"",
                quote_windows_arg(&strip_verbatim(&cmd_exe)),
                script
            );
            (cmd_exe, line, format!("cmd: {script}"))
        }
    };

    if cancel.load(Ordering::Acquire) {
        return Ok(ProcessOutcome {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            timed_out: false,
            cancelled: true,
            display_cmd,
        });
    }

    // Policy commits take the write side. Hold the read side through native process launch.
    let launch = access.legacy_requests.read().unwrap();
    if cancel.load(Ordering::Acquire) {
        return Ok(ProcessOutcome {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            timed_out: false,
            cancelled: true,
            display_cmd,
        });
    }
    let Some(principal) = access.principal_by_id(token_id) else {
        return Err("file access changed".into());
    };
    if !authorized_workspace_for(access, &principal, &req.root, &req.cwd_rel)
        .is_ok_and(|(path, _)| path == workspace_dir)
    {
        return Err("file access changed".into());
    }
    let write_workspace = !super::exec_policy::is_read_only_direct(req);
    let mut proc = match spawn(
        &SpawnConfig {
            application,
            command_line,
            cwd: workspace_dir.to_path_buf(),
            temp_dir: job_temp.to_path_buf(),
            sandboxed: !req.unsandboxed,
            write_workspace,
            protected_paths: access.write_protected_paths().to_vec(),
            limits: JobLimits {
                memory_bytes: Some(DEFAULT_EXEC_MEMORY_BYTES),
                max_processes: Some(DEFAULT_EXEC_MAX_PROCESSES),
            },
        },
        Some(cancel),
    ) {
        Ok(proc) => proc,
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted || cancel.load(Ordering::Acquire) => {
            return Ok(ProcessOutcome {
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                timed_out: false,
                cancelled: true,
                display_cmd,
            });
        }
        Err(e) => return Err(format!("failed to launch sandboxed command: {e}")),
    };

    drop(launch);
    let (mut stdout_file, mut stderr_file) = proc
        .take_pipes()
        .ok_or_else(|| "failed to capture command output pipes".to_string())?;
    let out_reader = std::thread::spawn(move || read_bounded(&mut stdout_file, MAX_STREAM_BYTES));
    let err_reader = std::thread::spawn(move || read_bounded(&mut stderr_file, MAX_STREAM_BYTES));

    let deadline = Instant::now() + timeout;
    let mut exit_code = None;
    let mut timed_out = false;
    let mut cancelled = false;
    loop {
        if cancel.load(Ordering::Acquire) {
            cancelled = true;
            proc.terminate();
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            proc.terminate();
            break;
        }
        match proc.wait_timeout(50) {
            Ok(Some(code)) => {
                exit_code = Some(code);
                break;
            }
            Ok(None) => {}
            Err(_) => {
                proc.terminate();
                break;
            }
        }
    }

    // 主进程已退出或超时/取消：立即清理 Job Object 中的残留子进程树，
    // 防止被后台孙进程继承的 stdout/stderr 管道写端保持打开导致读线程永久阻塞在 running。
    proc.terminate();
    drop(proc);

    let (stdout_bytes, out_trunc) = out_reader.join().unwrap_or_default();
    let (stderr_bytes, err_trunc) = err_reader.join().unwrap_or_default();

    Ok(ProcessOutcome {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
        timed_out,
        cancelled,
        display_cmd,
    })
}

#[cfg(not(windows))]
fn run_process(
    _access: &AccessRuntime,
    _token_id: &str,
    _req: &ValidatedExec,
    _workspace_dir: &Path,
    _job_temp: &Path,
    _cancel: &AtomicBool,
    _timeout: Duration,
) -> Result<ProcessOutcome, String> {
    Err("sandboxed execution is only supported on Windows".into())
}

fn read_bounded(reader: &mut impl Read, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let keep = n.min(max_bytes - out.len());
                    out.extend_from_slice(&buf[..keep]);
                    if keep < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn normalize_workspace_key(path: &Path) -> PathBuf {
    PathBuf::from(display_clean_path(path).to_ascii_lowercase())
}

fn display_clean_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
}

fn epoch_ms_after(delta: Duration) -> u64 {
    SystemTime::now()
        .checked_add(delta)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::Audit;
    use crate::profile::{ProfileKind, RuntimeProfile};

    #[test]
    fn expired_approval_sets_actor_and_audits_and_expired_session_is_marked() {
        let home = std::env::temp_dir().join(format!("muse-exec-exp-{}", token::generate()));
        std::fs::create_dir_all(&home).unwrap();
        let profile = RuntimeProfile {
            kind: ProfileKind::Development,
            home: home.clone(),
            onboarding_qa: false,
        };
        let (access, err) = AccessRuntime::open(&profile);
        assert!(err.is_none());
        let exec = ExecRuntime::new(&home, true, access);
        let audit = Arc::new(Audit::runtime(home.join("audit.jsonl")));
        exec.attach_audit(audit);

        let now = Instant::now();
        let past = now - Duration::from_secs(5);
        let (state_tx, _) = tokio::sync::watch::channel(0u64);
        {
            let mut st = exec.state.lock().unwrap();
            st.jobs.insert(
                "job_exp".into(),
                JobRecord {
                    token_id: "tok_1".into(),
                    token_label: "Muse-A".into(),
                    workspace_key: PathBuf::from("c:/proj"),
                    id: "job_exp".into(),
                    status: ExecJobStatus::AwaitingApproval,
                    sandboxed: true,
                    tier: RiskTier::Session,
                    root: "work".into(),
                    cwd_rel: "proj".into(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    duration_ms: None,
                    error: None,
                    approval_id: Some("apr_exp".into()),
                    risk_tags: vec!["shell_cmd"],
                    approval_expires: Some(past),
                    updated_at: past,
                    cancel_flag: Arc::new(AtomicBool::new(false)),
                    done_signal: Arc::new((Mutex::new(false), Condvar::new())),
                    state_tx,
                },
            );
            st.approvals.insert(
                "apr_exp".into(),
                PendingApproval {
                    view: ApprovalView {
                        id: "apr_exp".into(),
                        job_id: "job_exp".into(),
                        kind: "exec",
                        token_id: "tok_1".into(),
                        muse_name: Some("Muse-A".into()),
                        previous_muse_name: None,
                        token_note: String::new(),
                        token_hint: "mfa_...1".into(),
                        tier: RiskTier::Session,
                        allow_session: true,
                        root: "work".into(),
                        cwd: "proj".into(),
                        workspace_path: "C:\\proj".into(),
                        mode: ExecMode::Cmd,
                        command: "echo hi".into(),
                        sandboxed: true,
                        risk_tags: vec!["shell_cmd"],
                        reason: None,
                        created_at: "2026-12-03T06:00:00Z".into(),
                        expires_at_ms: 1,
                    },
                    token_id: "tok_1".into(),
                    token_label: "Muse-A".into(),
                    workspace_key: PathBuf::from("c:/proj"),
                    expires_at: past,
                    validated: validate_request(ExecRequest {
                        root: "work".into(),
                        cwd: Some("proj".into()),
                        mode: ExecMode::Cmd,
                        command: Some("echo hi".into()),
                        program: None,
                        args: Vec::new(),
                        timeout_sec: None,
                        wait_ms: None,
                        unsandboxed: false,
                        reason: None,
                    })
                    .unwrap(),
                    workspace_dir: PathBuf::from("C:\\proj"),
                },
            );
            st.sessions.insert(
                (
                    "tok_1".into(),
                    PathBuf::from("c:/proj"),
                    "cargo:test".into(),
                ),
                SessionEntry {
                    token_id: "tok_1".into(),
                    token_label: "Muse-A".into(),
                    root: "work".into(),
                    cwd: "proj".into(),
                    display_path: "C:\\proj".into(),
                    command_key: "cargo:test".into(),
                    expires_at: past,
                    expires_at_ms: 1,
                },
            );
        }

        // Trigger prune via pending_approvals + active_sessions
        assert!(exec.pending_approvals().is_empty());
        let recent = exec.recent_executions();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].status, ExecJobStatus::Expired);
        assert_eq!(recent[0].actor.as_deref(), Some("expired"));
        assert_eq!(
            recent[0].created_at.as_deref(),
            Some("2026-12-03T06:00:00Z")
        );
        assert!(recent[0].expired_at.is_some());

        let audit_raw = std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
        assert!(audit_raw.contains("approval_expired:apr_exp"));
        assert!(audit_raw.contains("created_at=2026-12-03T06:00:00Z"));
        assert!(audit_raw.contains("expired_at="));
        assert!(audit_raw.contains("\"actor\":\"expired\""));

        // Expired session is retained in view with expired=true, removed from active map
        let sessions = exec.active_sessions();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].expired);
        assert!(exec.state.lock().unwrap().sessions.is_empty());

        // Revoking sessions clears expired ones too
        exec.revoke_sessions();
        assert!(exec.active_sessions().is_empty());

        let _ = std::fs::remove_dir_all(home);
    }
}
