//! 一个监督层拥有 API 监听器和隧道；用户操作与恢复共享同一把异步锁。
use crate::core::{
    access::{AccessPolicy, GrantScope, ScopeMode},
    access_runtime::{AccessRuntime, HealthProbeGuard, IndexStatus},
    agent_tokens::{AgentTokenDraft, AgentTokenUpdate, AgentTokenView, IssuedAgentToken},
    api::{self, ApiOptions, ApiState, BridgePaths},
    audit::{Audit, AuditEntry, now_iso},
    config::BridgeConfig,
    exec_runtime::{
        ApprovalActor, ApprovalDecision, ApprovalEvent, ApprovalView, AuditSink, ExecRuntime,
        RecentExecView, SessionGrantView, TimedGrantTier, TimedGrantView,
    },
    remote_approval::{
        IssuedPairingCode, RemoteApprovalMode, RemoteApprovalRuntime, RemoteApprovalSnapshot,
    },
    search::{SearchRequest, SearchResponse},
    token,
};
use crate::profile::{
    DesktopState, DeviceNameUpdate, Language, ProviderKind, ProviderSettings, RuntimeProfile,
    valid_device_name,
};
use crate::tunnel::{
    Health, TunnelManager, TunnelObservation, TunnelStatus, observe_tailscale_target,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, watch};

fn supervisor_interval(failures: u32) -> Duration {
    Duration::from_secs(15 << failures.saturating_sub(1).min(3))
}

struct Runtime {
    api_task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    shutdown: Option<watch::Sender<bool>>,
    tunnel: TunnelManager,
    actual_port: u16,
    retries: u32,
    generation: u64,
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(task) = self.api_task.take() {
            task.abort();
        }
    }
}
#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub run_id: String,
    pub profile: crate::profile::ProfileKind,
    pub initialized: bool,
    pub connection_configured: bool,
    pub access_configured: bool,
    pub file_access: Option<AccessPolicy>,
    pub ntfs_search_service: Option<bool>,
    pub(crate) index_status: IndexStatus,
    pub agent_enabled: bool,
    pub agent_ready: bool,
    pub agent_token_version: Option<String>,
    pub agent_tokens: Vec<AgentTokenView>,
    pub exec_supported: bool,
    pub exec_enabled: bool,
    pub exec_available: bool,
    pub legacy_api_enabled: bool,
    pub legacy_api_can_enable: bool,
    pub pending_approvals: Vec<ApprovalView>,
    pub exec_sessions: Vec<SessionGrantView>,
    pub timed_grants: Vec<TimedGrantView>,
    pub recent_execs: Vec<RecentExecView>,
    pub remote_approval: RemoteApprovalSnapshot,
    pub fresh_setup: bool,
    pub setup_error: Option<String>,
    pub file_token_version: Option<String>,
    pub home: String,
    pub config: BridgeConfig,
    pub desktop: DesktopState,
    pub suggested_device_name: Option<String>,
    pub status: TunnelStatus,
    pub stats: Value,
    pub dependencies: Value,
    pub capabilities: crate::capabilities::CapabilityBoundary,
    pub version: &'static str,
    pub log_bytes: u64,
    pub log_errors: Vec<String>,
}

#[derive(Clone, Copy, Deserialize)]
pub(crate) struct FileAccessEdit {
    pub(super) expected_mode: Option<ScopeMode>,
    pub(super) enable_all_operations: bool,
}

struct ApiAuditSink(ApiState);

impl AuditSink for ApiAuditSink {
    fn record_exec(&self, entry: AuditEntry) {
        self.0.audit().record(&entry);
    }
    fn redact(&self, text: &str) -> String {
        self.0.audit().redact_text(text)
    }
}

pub struct ServiceController {
    pub profile: RuntimeProfile,
    pub api: ApiState,
    pub logs: Arc<Audit>,
    access: Arc<AccessRuntime>,
    exec: Arc<ExecRuntime>,
    remote_approval: Arc<RemoteApprovalRuntime>,
    access_update: Mutex<()>,
    desktop: RwLock<DesktopState>,
    runtime: Mutex<Runtime>,
    status: watch::Sender<TunnelStatus>,
    initialized: AtomicBool,
    legacy_config_loaded: AtomicBool,
    fresh_setup: bool,
    setup_error: RwLock<Option<String>>,
    tools: std::sync::Mutex<Option<(Instant, Value)>>,
    run_id: String,
    port_override: Option<u16>,
    pub exiting: AtomicBool,
    maintenance: AtomicBool,
    ntfs_service_observed: AtomicBool,
}
impl ServiceController {
    pub fn open(profile: RuntimeProfile) -> Arc<Self> {
        Self::open_inner(profile, None)
    }
    fn open_inner(profile: RuntimeProfile, port_override: Option<u16>) -> Arc<Self> {
        let initialization = profile.initialize_development().err();
        let loaded = BridgeConfig::load_from(&profile.config_path()).and_then(|mut config| {
            profile
                .validate_config_scope(&config)
                .map_err(std::io::Error::other)?;
            if profile.is_development() {
                config.port = 18795;
            }
            Ok(config)
        });
        let loaded_token = token::load(&profile.token_path());
        let legacy_config_loaded = loaded.is_ok();
        let initialized = legacy_config_loaded && loaded_token.is_ok();
        let desktop_result = profile.load_desktop_with_meta();
        let is_missing = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
        let fresh_setup = initialization.is_none()
            && loaded.as_ref().is_err_and(is_missing)
            && loaded_token.as_ref().is_err_and(is_missing)
            && matches!(profile.state_path().try_exists(), Ok(false));
        let (access, access_error) = AccessRuntime::open(&profile);
        let (mut desktop, desktop_error, legacy_api_explicit) = match desktop_result {
            Ok((state, explicit)) => (state, None, explicit),
            Err(error) => (DesktopState::default(), Some(error), false),
        };
        if initialization.is_none()
            && access_error.is_none()
            && desktop_error.is_none()
            && !legacy_api_explicit
            && initialized
            && !access.agent_enabled()
        {
            // 方案 A 自动迁移：尚无显式偏好且已存在旧版 config.json + token、
            // 未启用新版 Agent 的存量用户自动保持旧版 /api 开启，且不提前写盘。
            desktop.legacy_api_enabled = true;
        }
        let mut setup_error = initialization.or(desktop_error).or(access_error);
        if setup_error.is_none() {
            if desktop.legacy_api_enabled {
                setup_error = match (&loaded, &loaded_token) {
                    (Err(_), Err(_)) => Some(
                        "无法读取现有目录配置和本机令牌，请检查 config.json 与 token 文件。".into(),
                    ),
                    (Err(_), _) => {
                        Some("无法读取现有目录配置，请检查 config.json 和开放目录。".into())
                    }
                    (_, Err(_)) => Some("无法读取本机令牌，请检查 token 文件。".into()),
                    _ => None,
                };
            } else if fresh_setup && access.policy().is_none() {
                setup_error = Some("请选择开放目录。".into());
            } else if access.policy().is_none()
                && loaded.as_ref().is_err_and(|error| !is_missing(error))
            {
                setup_error = Some("无法读取现有目录配置，请检查 config.json 和开放目录。".into());
            }
        }
        let config = loaded.unwrap_or_else(|_| BridgeConfig {
            port: profile.default_port(),
            read_only: true,
            roots: Default::default(),
        });
        let paths = BridgePaths {
            config: profile.config_path(),
            token: profile.token_path(),
            audit: profile.home.join("audit.log"),
        };
        let (api, _) = ApiState::new(
            config,
            loaded_token.unwrap_or_else(|_| token::generate()),
            paths,
            ApiOptions::default(),
        );
        api.attach_access(access.clone());
        api.set_legacy_api_enabled(desktop.legacy_api_enabled);
        desktop.exec_enabled &= cfg!(windows);
        desktop.remote_approval_enabled &= cfg!(windows);
        let exec = ExecRuntime::new(&profile.home, desktop.exec_enabled, access.clone());
        exec.attach_audit(Arc::new(ApiAuditSink(api.clone())));
        api.attach_exec(exec.clone());
        let (remote_approval, remote_approval_err) = RemoteApprovalRuntime::open(
            &profile.home,
            desktop.remote_approval_enabled,
            desktop.remote_approval_mode,
        );
        exec.set_remote_approval_ttl(remote_approval.is_enabled());
        api.attach_remote_approval(remote_approval.clone());
        let logs = Arc::new(Audit::runtime(profile.home.join("server.log")));
        if let Some(err) = remote_approval_err {
            logs.runtime_entry("warning", &err);
        }
        logs.protect_secret(&api.token());
        if let Some(secret) = access.take_migrated_legacy_secret() {
            api.audit().protect_secret(&secret);
            logs.protect_secret(&secret);
            logs.runtime_entry(
                "info",
                "已将原有 Muse 专用令牌升级为多令牌哈希存储，现有连接无需重新配置",
            );
        }
        let mut tunnel = TunnelManager::new(profile.clone());
        let port = api.config_snapshot().port;
        tunnel.adopt_pending_owner(&desktop.provider, port);
        let (status, _) = watch::channel(TunnelStatus {
            health: Health::Paused,
            enabled: desktop.desired_enabled,
            note: "连接已暂停".into(),
            ..Default::default()
        });
        let controller = Arc::new(Self {
            profile,
            api,
            logs,
            access,
            exec,
            remote_approval,
            access_update: Mutex::new(()),
            desktop: RwLock::new(desktop),
            runtime: Mutex::new(Runtime {
                api_task: None,
                shutdown: None,
                tunnel,
                actual_port: port,
                retries: 0,
                generation: 0,
            }),
            status,
            initialized: AtomicBool::new(initialized),
            legacy_config_loaded: AtomicBool::new(legacy_config_loaded),
            fresh_setup,
            setup_error: RwLock::new(setup_error),
            tools: std::sync::Mutex::new(None),
            run_id: format!(
                "{}-{}",
                std::process::id(),
                chrono::Utc::now().timestamp_millis()
            ),
            port_override,
            exiting: AtomicBool::new(false),
            maintenance: AtomicBool::new(false),
            ntfs_service_observed: AtomicBool::new(false),
        });
        controller
            .api
            .attach_device_names(Arc::downgrade(&controller));
        {
            let weak = Arc::downgrade(&controller);
            controller
                .remote_approval
                .attach_change_listener(Arc::new(move || {
                    if let Some(ctrl) = weak.upgrade() {
                        ctrl.exec.bump_external_event();
                        ctrl.status.send_modify(|_| {});
                    }
                }));
        }
        controller
    }
    pub fn snapshot(&self) -> Snapshot {
        let initialized = self.initialized.load(Ordering::Relaxed);
        let legacy_api_enabled = self.api.legacy_api_enabled();
        let legacy_active = legacy_api_enabled && initialized;
        let file_access = self.access.policy();
        let agent_enabled = self.access.agent_enabled();
        let agent_ready = self.access.agent_ready();
        let exec_available = self.exec.available();
        let setup_error = self.setup_error.read().unwrap().clone();
        let legacy_api_can_enable = setup_error.is_none()
            && (self.legacy_config_loaded.load(Ordering::Relaxed)
                || file_access.as_ref().is_some_and(|policy| {
                    policy.mode == ScopeMode::Folders
                        && policy.read == GrantScope::Folders
                        && !policy.roots.is_empty()
                }));
        let ntfs_search_service = self.access.ntfs_search_service();
        let service_running = ntfs_search_service == Some(true);
        if service_running && !self.ntfs_service_observed.swap(true, Ordering::AcqRel) {
            self.prewarm_file_search();
        } else if !service_running {
            self.ntfs_service_observed.store(false, Ordering::Release);
        }
        Snapshot {
            run_id: self.run_id.clone(),
            profile: self.profile.kind,
            initialized,
            connection_configured: legacy_active || agent_enabled,
            access_configured: legacy_active || file_access.is_some(),
            fresh_setup: self.fresh_setup && !initialized && file_access.is_none(),
            file_access,
            ntfs_search_service,
            index_status: self.access.index_status(),
            agent_enabled,
            agent_ready,
            agent_token_version: self.access.agent_token_version(),
            agent_tokens: self.access.agent_token_views(self.exec.is_enabled()),
            exec_supported: cfg!(windows),
            exec_enabled: self.exec.is_enabled(),
            exec_available,
            legacy_api_enabled,
            legacy_api_can_enable,
            pending_approvals: self.exec.pending_approvals(),
            exec_sessions: self.exec.active_sessions(),
            timed_grants: self.exec.active_timed_grants(),
            recent_execs: self.exec.recent_executions(),
            remote_approval: self.remote_approval.snapshot(),
            setup_error,
            file_token_version: if legacy_active {
                token::file_version(&self.api.paths().token)
            } else {
                None
            },
            home: self.profile.home.to_string_lossy().into(),
            config: self.api.file_view(),
            desktop: self.desktop_state(),
            suggested_device_name: suggested_device_name(),
            status: self.status(),
            stats: self.api.stats_snapshot(),
            dependencies: self.tool_status(),
            capabilities: crate::capabilities::file_tools_boundary(agent_ready, exec_available),
            version: env!("CARGO_PKG_VERSION"),
            log_bytes: self
                .api
                .audit()
                .disk_bytes()
                .saturating_add(self.logs.disk_bytes()),
            log_errors: [self.api.audit().error(), self.logs.error()]
                .into_iter()
                .flatten()
                .collect(),
        }
    }
    pub fn legacy_api_ready(&self) -> bool {
        self.api.legacy_api_enabled() && self.initialized.load(Ordering::Relaxed)
    }
    fn connection_configured(&self) -> bool {
        self.legacy_api_ready() || self.access.agent_enabled()
    }

    pub async fn create_agent_token(
        &self,
        draft: AgentTokenDraft,
    ) -> Result<IssuedAgentToken, String> {
        let _update = self.access_update.lock().await;
        if let Some(error) = self.setup_error.read().unwrap().clone() {
            return Err(error);
        }
        let access = self.access.clone();
        let api = self.api.clone();
        let logs = self.logs.clone();
        let global_exec = self.exec.is_enabled();
        let issued = tokio::task::spawn_blocking(move || {
            let issued = access.create_agent_token(draft, global_exec, |secret| {
                api.audit().protect_secret(secret);
                logs.protect_secret(secret);
            })?;
            logs.runtime_entry(
                "info",
                &format!(
                    "已创建 Muse 专用令牌（{}），明文仅展示一次",
                    issued.token.token_hint
                ),
            );
            Ok::<IssuedAgentToken, String>(issued)
        })
        .await
        .map_err(|_| "创建 Muse 专用令牌未完成".to_string())??;
        self.reset_agent_public_result();
        self.status.send_modify(|_| {});
        Ok(issued)
    }

    pub async fn update_agent_token(
        &self,
        id: &str,
        update: AgentTokenUpdate,
    ) -> Result<AgentTokenView, String> {
        let _update = self.access_update.lock().await;
        if let Some(error) = self.setup_error.read().unwrap().clone() {
            return Err(error);
        }
        let access = self.access.clone();
        let logs = self.logs.clone();
        let global_exec = self.exec.is_enabled();
        let token_id = id.to_owned();
        let enabled = update.enabled;
        let view = tokio::task::spawn_blocking(move || {
            let view = access.update_agent_token(&token_id, update, global_exec)?;
            logs.runtime_entry(
                "info",
                &format!("已更新 Muse 专用令牌配置（{}）", view.token_hint),
            );
            Ok::<AgentTokenView, String>(view)
        })
        .await
        .map_err(|_| "更新 Muse 专用令牌未完成".to_string())??;
        if !enabled {
            self.exec.abort_token(id, "Muse 专用令牌已停用");
        } else {
            self.exec.reconcile_access();
        }
        self.reset_agent_public_result();
        self.status.send_modify(|_| {});
        Ok(view)
    }

    pub async fn rotate_agent_token(&self, id: &str) -> Result<IssuedAgentToken, String> {
        let _update = self.access_update.lock().await;
        if let Some(error) = self.setup_error.read().unwrap().clone() {
            return Err(error);
        }
        let access = self.access.clone();
        let api = self.api.clone();
        let logs = self.logs.clone();
        let global_exec = self.exec.is_enabled();
        let token_id = id.to_owned();
        let issued = tokio::task::spawn_blocking(move || {
            let issued = access.rotate_agent_token(&token_id, global_exec, |secret| {
                api.audit().protect_secret(secret);
                logs.protect_secret(secret);
            })?;
            logs.runtime_entry(
                "info",
                &format!(
                    "已轮换 Muse 专用令牌（新标识：{}），旧令牌立即失效",
                    issued.token.token_hint
                ),
            );
            Ok::<IssuedAgentToken, String>(issued)
        })
        .await
        .map_err(|_| "轮换 Muse 专用令牌未完成".to_string())??;
        self.exec.abort_token(id, "Muse 专用令牌已轮换");
        self.reset_agent_public_result();
        self.status.send_modify(|_| {});
        Ok(issued)
    }

    pub async fn revoke_agent_token(&self, id: &str) -> Result<(), String> {
        let _update = self.access_update.lock().await;
        let access = self.access.clone();
        let logs = self.logs.clone();
        let token_id = id.to_owned();
        let removed = tokio::task::spawn_blocking(move || {
            let removed = access.revoke_agent_token_by_id(&token_id)?;
            if removed {
                logs.runtime_entry("info", "已撤销指定的 Muse 专用令牌");
            }
            Ok::<bool, String>(removed)
        })
        .await
        .map_err(|_| "撤销 Muse 专用令牌未完成".to_string())??;
        if !removed {
            return Ok(());
        }
        self.exec.abort_token(id, "Muse 专用令牌已撤销");
        self.after_tokens_cleared_if_empty().await?;
        self.status.send_modify(|_| {});
        Ok(())
    }

    pub async fn revoke_all_agent_tokens(&self) -> Result<(), String> {
        let _update = self.access_update.lock().await;
        let access = self.access.clone();
        let logs = self.logs.clone();
        tokio::task::spawn_blocking(move || {
            access.revoke_all_agent_tokens()?;
            logs.runtime_entry("info", "已撤销全部 Muse 专用令牌");
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "撤销 Muse 专用令牌未完成".to_string())??;
        self.exec.abort_all("Muse 专用令牌已全部撤销");
        self.after_tokens_cleared_if_empty().await?;
        self.status.send_modify(|_| {});
        Ok(())
    }

    async fn after_tokens_cleared_if_empty(&self) -> Result<(), String> {
        self.reset_agent_public_result();
        if !self.access.agent_enabled()
            && self.initialized.load(Ordering::Relaxed)
            && !self.api.legacy_api_enabled()
        {
            // 显式落盘关闭状态，避免旧版 token 仍留在磁盘时重启被误判为纯旧版用户。
            let _ = self.update_desktop(|state| {
                state.legacy_api_enabled = false;
                Ok(true)
            });
        }
        if !self.connection_configured() && self.desktop_state().desired_enabled {
            self.toggle(false)
                .await
                .map_err(|error| format!("Muse 专用令牌已撤销，暂停连接时遇到问题：{error}"))?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn set_agent_access(&self, enabled: bool) -> Result<(), String> {
        if enabled {
            let _ = self
                .create_agent_token(AgentTokenDraft {
                    note: String::new(),
                    scopes: crate::core::agent_tokens::AgentTokenScopes::default(),
                    roots: None,
                })
                .await?;
            Ok(())
        } else {
            self.revoke_all_agent_tokens().await
        }
    }

    pub(crate) fn notify_client_identity_changed(&self, previous: Option<&str>, current: &str) {
        let msg = match previous {
            Some(prev) => format!("Muse 名称已同步更新：{prev} → {current}"),
            None => format!("Muse 已接入并同步名称：{current}"),
        };
        self.logs.runtime_entry("info", &msg);
        self.status.send_modify(|_| {});
    }

    pub fn pending_agent_token_secret(&self, id: &str) -> Option<String> {
        self.access.pending_agent_token_secret(id)
    }

    pub fn list_authorized_roots(&self) -> Vec<crate::core::access_runtime::AuthorizedFolderNode> {
        self.access.list_authorized_roots()
    }

    pub fn list_authorized_subfolders(
        &self,
        alias: &str,
        relative: Option<&str>,
    ) -> Result<Vec<crate::core::access_runtime::AuthorizedFolderNode>, String> {
        self.access.list_authorized_subfolders(alias, relative)
    }

    pub fn validate_openable_folder(&self, raw_path: &str) -> Result<std::path::PathBuf, String> {
        let extra: Vec<std::path::PathBuf> = self
            .exec
            .pending_approvals()
            .into_iter()
            .map(|a| std::path::PathBuf::from(a.workspace_path))
            .collect();
        self.access.validate_openable_folder(raw_path, &extra)
    }

    pub fn legacy_token_path(&self) -> Result<std::path::PathBuf, String> {
        if self.legacy_api_ready() && self.profile.token_path().is_file() {
            Ok(self.profile.token_path())
        } else {
            Err("请先在「设置 → 兼容性」开启旧版 /api 接口".into())
        }
    }

    pub async fn rotate_file_token(&self) -> Result<(), String> {
        let _operation = self.runtime.lock().await;
        if !self.legacy_api_ready() {
            return Err("请先在「设置 → 兼容性」开启旧版 /api 接口".into());
        }
        let api = self.api.clone();
        tokio::task::spawn_blocking(move || api.rotate_token())
            .await
            .map_err(|_| "文件令牌轮换未完成".to_string())??;
        self.logs.protect_secret(&self.api.token());
        self.logs
            .runtime_entry("info", "文件令牌已轮换，请在本机更新安全卡片");
        self.status.send_modify(|status| {
            status.public_verified = None;
        });
        Ok(())
    }

    pub(crate) async fn agent_probe_context(
        &self,
    ) -> Result<(String, HealthProbeGuard, Option<String>, AccessPolicy), String> {
        let _update = self.access_update.lock().await;
        let policy = self
            .access
            .policy()
            .filter(|_| self.access.agent_ready())
            .ok_or("请先保存文件授权并创建已启用的 Muse 专用令牌")?;
        let token_version = self.access.agent_token_version();
        let (probe_secret, guard) = self.access.begin_health_probe();
        Ok((probe_secret, guard, token_version, policy))
    }

    pub async fn save_file_access(&self, policy: AccessPolicy) -> Result<(), String> {
        self.save_file_access_edit(policy, None).await
    }

    pub(crate) async fn save_file_access_edit(
        &self,
        mut policy: AccessPolicy,
        edit: Option<FileAccessEdit>,
    ) -> Result<(), String> {
        let _update = self.access_update.lock().await;
        let saved = self.access.policy();
        if let Some(edit) = edit
            && edit.expected_mode != saved.as_ref().map(|saved| saved.mode)
        {
            return Err("文件权限已变更，请检查后重新保存。".into());
        }
        self.access.validate(&policy)?;
        if !edit.is_some_and(|edit| edit.enable_all_operations)
            && let Some(saved) = saved.as_ref().filter(|saved| saved.mode != policy.mode)
        {
            let scopes = [policy.search, policy.read, policy.write];
            if scopes.contains(&GrantScope::AllLocal) {
                return Err("切换到磁盘模式前，请确认对所选范围启用全部操作。".into());
            }
            if scopes.contains(&GrantScope::Folders) {
                let access = self.access.clone();
                let saved = saved.clone();
                policy = tokio::task::spawn_blocking(move || {
                    access.preserve_folder_access(&saved, policy)
                })
                .await
                .map_err(|_| "保存文件授权未完成".to_string())??;
            }
        }
        if saved.as_ref() == Some(&policy) {
            return Ok(());
        }
        let initialized = self.initialized.load(Ordering::Relaxed);
        let legacy_enabled = self.api.legacy_api_enabled();
        let legacy_read_only = initialized && self.api.read_only();
        // Bootstrap a narrow v0.3 entry only when legacy /api is enabled and the user selects folders.
        if legacy_enabled
            && !initialized
            && initialization_files_absent(&self.profile)
            && policy.mode == ScopeMode::Folders
            && policy.read == GrantScope::Folders
        {
            self.configure(BridgeConfig {
                port: self.api.config_snapshot().port,
                roots: policy.roots.clone(),
                read_only: true,
            })
            .await?;
        }
        let access = self.access.clone();
        let exec = self.exec.clone();
        tokio::task::spawn_blocking(move || {
            access.save_and_reconcile(policy, legacy_read_only, || exec.reconcile_access())
        })
        .await
        .map_err(|_| "保存文件授权未完成".to_string())??;
        self.reset_agent_public_result();
        if self.initialized.load(Ordering::Relaxed)
            || initialization_files_absent(&self.profile)
            || (!legacy_enabled && self.legacy_config_loaded.load(Ordering::Relaxed))
        {
            let mut setup_error = self.setup_error.write().unwrap();
            if !matches!(
                setup_error.as_deref(),
                Some("无法保护凭证目录权限" | "无法安全读取 Agent 令牌，请检查凭证文件和目录权限")
            ) {
                *setup_error = None;
            }
        }
        self.prewarm_file_search();
        Ok(())
    }

    pub fn local_disk_aliases(&self) -> Vec<String> {
        self.access.local_disk_aliases()
    }

    pub async fn search_local_files(
        &self,
        request: SearchRequest,
    ) -> Result<SearchResponse, String> {
        self.access.clone().search_local(request).await
    }
    pub async fn clear_search_index(&self) -> Result<(), String> {
        let access = self.access.clone();
        tokio::task::spawn_blocking(move || access.clear_index())
            .await
            .map_err(|_| "清理索引任务中断".to_string())?
    }

    pub fn index_folder_path(&self) -> std::path::PathBuf {
        let dir = self.access.index_home();
        if dir.is_dir() {
            dir.to_path_buf()
        } else {
            self.profile.home.clone()
        }
    }

    pub async fn clear_logs(&self) -> Result<(), String> {
        let api = self.api.clone();
        let runtime = self.logs.clone();
        tokio::task::spawn_blocking(move || {
            api.audit().clear()?;
            runtime.clear()?;
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "清除日志任务中断".to_string())?
    }

    pub async fn rebuild_search_index(&self) -> Result<(), String> {
        let access = self.access.clone();
        tokio::task::spawn_blocking(move || access.resume_index())
            .await
            .map_err(|_| "重新建库任务中断".to_string())??;
        self.prewarm_file_search();
        Ok(())
    }
    pub fn cancel_local_file_search(&self) {
        self.access.cancel_search();
    }
    pub(crate) fn invalidate_tool_status(&self) {
        *self.tools.lock().unwrap() = None;
    }
    fn tool_status(&self) -> Value {
        let mut tools = self.tools.lock().unwrap();
        if let Some((checked, status)) = &*tools
            && checked.elapsed() < Duration::from_secs(60)
        {
            return status.clone();
        }
        let status = json!({
            "tailscale": crate::tunnel::discover_executable("tailscale.exe").is_some(),
            "cloudflared": crate::tunnel::discover_executable("cloudflared.exe").is_some(),
            "simulated": self.profile.is_development(),
        });
        *tools = Some((Instant::now(), status.clone()));
        status
    }
    pub(crate) fn desktop_state(&self) -> DesktopState {
        self.desktop.read().unwrap().clone()
    }
    pub fn status(&self) -> TunnelStatus {
        self.status.borrow().clone()
    }
    pub fn subscribe(&self) -> watch::Receiver<TunnelStatus> {
        self.status.subscribe()
    }
    fn publish(
        &self,
        health: Health,
        api_up: bool,
        observation: TunnelObservation,
        note: String,
        port: u16,
    ) {
        let mut next = TunnelStatus {
            health,
            api_up,
            cloudflared_running: (self.desktop_state().provider.kind
                == ProviderKind::CloudflareNamed)
                .then_some(observation.configured),
            cloudflare_diagnostic: observation.cloudflare_diagnostic,
            agent_probe_at: None,
            funnel_up: observation.configured && observation.online,
            url: observation.url,
            enabled: self.desktop.read().unwrap().desired_enabled,
            last_check: now_iso(),
            note,
            api_port: port,
            public_verified: None,
            agent_public_verified: None,
        };
        let mut log_note = None;
        self.status.send_modify(|previous| {
            if previous.api_up
                && next.api_up
                && previous.funnel_up
                && next.funnel_up
                && previous.url == next.url
                && previous.api_port == next.api_port
                && previous.health == next.health
                && previous.enabled == next.enabled
            {
                next.public_verified = previous.public_verified;
                next.agent_public_verified = previous.agent_public_verified;
                next.agent_probe_at.clone_from(&previous.agent_probe_at);
                if previous.public_verified.is_some() {
                    next.note = previous.note.clone();
                }
            }
            if previous.health != next.health || previous.note != next.note {
                log_note = Some(next.note.clone());
            }
            *previous = next;
        });
        if let Some(note) = log_note {
            self.logs.runtime_entry("info", &note);
        }
    }
    pub fn spawn_supervisor(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        tauri::async_runtime::spawn(async move {
            loop {
                let Some(controller) = weak.upgrade() else {
                    break;
                };
                if controller.exiting.load(Ordering::Relaxed) {
                    break;
                }
                controller.supervise().await;
                let retry = controller.runtime.lock().await.retries;
                drop(controller);
                tokio::time::sleep(supervisor_interval(retry)).await;
            }
        });
    }
    /// 归属探针与当前启用的表面对齐：有 Agent 令牌时探 /agent/v1/health，
    /// 否则仅当旧版 /api 已开启时探 /api/health?compact=1。
    async fn probe_owned(&self, port: u16) -> bool {
        if self.access.agent_enabled() {
            let (probe_secret, _guard) = self.access.begin_health_probe();
            probe_owned_agent_api(port, &probe_secret).await
        } else if self.api.legacy_api_enabled() {
            probe_owned_api(port, &self.api.token()).await
        } else {
            false
        }
    }
    async fn supervise(&self) {
        self.supervise_with(|port, kind, https_port| async move {
            if !self.probe_owned(port).await {
                return None;
            }
            Some(if self.profile.is_development() {
                Ok(TunnelObservation::simulated(true))
            } else {
                observe_tailscale_target(port, &kind, https_port).await
            })
        })
        .await;
    }
    async fn supervise_with<Fut>(&self, probe: impl FnOnce(u16, ProviderKind, u16) -> Fut)
    where
        Fut: std::future::Future<Output = Option<Result<TunnelObservation, String>>>,
    {
        let (generation, port, kind, https_port) = {
            let mut runtime = self.runtime.lock().await;
            if self.exiting.load(Ordering::Relaxed) || self.maintenance.load(Ordering::Relaxed) {
                return;
            }
            if !self.desktop_state().desired_enabled {
                // Only a matching ownership ledger permits interrupted-pause cleanup.
                if runtime.tunnel.is_owned()
                    && let Err(error) = self.stop_locked(&mut runtime).await
                {
                    self.logs.runtime_entry("error", &error);
                }
                return;
            }
            if !self.connection_configured()
                || self.setup_error.read().unwrap().is_some()
                || self.status().health == Health::Conflict
            {
                return;
            }
            let Some((kind, https_port)) =
                runtime.tunnel.live_tailscale_target(runtime.actual_port)
            else {
                let result = self.start_locked(&mut runtime).await;
                self.record_retry(&mut runtime, result);
                return;
            };
            if runtime
                .api_task
                .as_ref()
                .is_none_or(|task| task.is_finished())
            {
                let result = self.start_locked(&mut runtime).await;
                self.record_retry(&mut runtime, result);
                return;
            }
            (runtime.generation, runtime.actual_port, kind, https_port)
        };
        self.finish_observation(generation, probe(port, kind, https_port).await)
            .await;
    }
    async fn finish_observation(
        &self,
        generation: u64,
        observation: Option<Result<TunnelObservation, String>>,
    ) {
        let mut runtime = self.runtime.lock().await;
        if runtime.generation != generation
            || self.exiting.load(Ordering::Relaxed)
            || self.maintenance.load(Ordering::Relaxed)
            || !self.desktop_state().desired_enabled
        {
            return;
        }
        let result = match observation {
            Some(observed)
                if runtime
                    .api_task
                    .as_ref()
                    .is_some_and(|task| !task.is_finished()) =>
            {
                self.reconcile_tunnel(&mut runtime, observed).await
            }
            _ => self.start_locked(&mut runtime).await,
        };
        self.record_retry(&mut runtime, result);
    }
    fn record_retry(&self, runtime: &mut Runtime, result: Result<(), String>) {
        if let Err(error) = result {
            runtime.retries = runtime.retries.saturating_add(1);
            self.logs.runtime_entry("error", &error);
        }
    }
    async fn start_locked(&self, runtime: &mut Runtime) -> Result<(), String> {
        runtime.generation = runtime.generation.wrapping_add(1);
        if !self.connection_configured() {
            return Err("请先保存文件授权并启用 Muse 文件工具".into());
        }
        if runtime.api_task.as_ref().is_some_and(|t| t.is_finished()) {
            runtime.api_task.take();
            runtime.shutdown.take();
            self.logs
                .runtime_entry("warning", "内置 API 任务已退出，正在恢复");
        }
        if runtime.api_task.is_none() {
            let config = self.api.config_snapshot();
            let port = self.port_override.unwrap_or_else(|| {
                if self.profile.is_development() {
                    18795
                } else {
                    config.port
                }
            });
            self.publish(
                Health::Starting,
                false,
                Default::default(),
                "正在启动文件服务".into(),
                port,
            );
            let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                Ok(listener) => listener,
                Err(e) => {
                    let message = if e.kind() == std::io::ErrorKind::AddrInUse {
                        format!("端口 {port} 被其他进程占用；本应用未取得服务归属")
                    } else {
                        format!("文件服务无法监听：{}", e.kind())
                    };
                    self.publish(
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                            Health::Conflict
                        } else {
                            Health::Down
                        },
                        false,
                        Default::default(),
                        message.clone(),
                        port,
                    );
                    return Err(message);
                }
            };
            runtime.actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let (tx, rx) = watch::channel(false);
            let api = self.api.clone();
            runtime.api_task = Some(tokio::spawn(async move {
                api::serve_listener(api, listener, rx).await
            }));
            runtime.shutdown = Some(tx);
        }
        if !self.probe_owned(runtime.actual_port).await {
            self.stop_api(runtime).await;
            self.publish(
                Health::Down,
                false,
                Default::default(),
                "内置 API 鉴权健康检查失败；已停止本应用监听".into(),
                runtime.actual_port,
            );
            return Err("内置 API 健康检查失败".into());
        }
        let observed = runtime.tunnel.observe().await;
        self.reconcile_tunnel(runtime, observed).await
    }
    async fn reconcile_tunnel(
        &self,
        runtime: &mut Runtime,
        observed: Result<TunnelObservation, String>,
    ) -> Result<(), String> {
        let provider = self.desktop_state().provider;
        if provider.kind == ProviderKind::CloudflareNamed
            && runtime.tunnel.is_owned()
            && let Ok(observation) = &observed
            && !observation.configured
        {
            self.logs.runtime_entry("warning", &observation.note);
            if let Some(diagnostic) = &observation.cloudflare_diagnostic {
                self.logs.runtime_entry("warning", diagnostic.message);
            }
        }
        let observed = match observed {
            Ok(o)
                if runtime.tunnel.is_borrowed()
                    || (runtime.tunnel.is_owned()
                        && o.configured
                        && (o.online || !provider.kind.is_tailscale())) =>
            {
                Ok(o)
            }
            Err(error) if runtime.tunnel.is_borrowed() => Err(error),
            _ => runtime.tunnel.start(&provider, runtime.actual_port).await,
        };
        match observed {
            Ok(observation) => {
                let health = if observation.configured && observation.online {
                    Health::Up
                } else {
                    Health::Degraded
                };
                let note = observation.note.clone();
                runtime.retries = if health == Health::Up {
                    0
                } else {
                    runtime.retries.saturating_add(1)
                };
                self.publish(health, true, observation, note, runtime.actual_port);
                Ok(())
            }
            Err(error) => {
                self.invalidate_tool_status();
                self.publish(
                    if runtime.tunnel.configuration_conflict {
                        Health::Conflict
                    } else {
                        Health::Degraded
                    },
                    true,
                    Default::default(),
                    format!("本地 API 正常，隧道不可用：{error}"),
                    runtime.actual_port,
                );
                Err(error)
            }
        }
    }
    async fn stop_api(&self, runtime: &mut Runtime) {
        if let Some(tx) = runtime.shutdown.take() {
            let _ = tx.send(true);
        }
        if let Some(mut task) = runtime.api_task.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
    }
    async fn stop_locked(&self, runtime: &mut Runtime) -> Result<(), String> {
        self.access.cancel_search();
        self.exec.abort_all("连接已暂停");
        runtime.generation = runtime.generation.wrapping_add(1);
        self.publish(
            Health::Stopping,
            self.status().api_up,
            Default::default(),
            "正在停止连接".into(),
            runtime.actual_port,
        );
        let result = runtime.tunnel.stop().await;
        self.stop_api(runtime).await;
        self.publish(
            if result.is_ok() {
                Health::Paused
            } else {
                Health::Degraded
            },
            false,
            Default::default(),
            match &result {
                Err(e) => format!("文件服务已停止，隧道清理失败：{e}"),
                Ok(crate::tunnel::TunnelStopOutcome::PreservedBorrowed) => {
                    "连接已暂停。你手动配置的 Tailscale 映射已保留。".into()
                }
                Ok(crate::tunnel::TunnelStopOutcome::PreservedExternal) => {
                    "连接已暂停。检测到 Tailscale 映射已被外部修改，已保留当前配置。".into()
                }
                Ok(crate::tunnel::TunnelStopOutcome::Stopped) => "连接已暂停".into(),
            },
            runtime.actual_port,
        );
        result.map(|_| ())
    }
    fn update_desktop(
        &self,
        update: impl FnOnce(&mut DesktopState) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let mut current = self.desktop.write().unwrap();
        let mut next = current.clone();
        if !update(&mut next)? {
            return Ok(false);
        }
        self.profile.save_desktop(&next)?;
        *current = next;
        Ok(true)
    }
    pub async fn toggle(&self, enable: bool) -> Result<TunnelStatus, String> {
        let mut runtime = self.runtime.lock().await;
        if enable
            && (self.maintenance.load(Ordering::Acquire) || self.exiting.load(Ordering::Acquire))
        {
            return Err("连接暂不可用".into());
        }
        runtime.retries = 0;
        if enable {
            if let Some(error) = self.setup_error.read().unwrap().clone() {
                return Err(error);
            }
            self.update_desktop(|state| {
                state.desired_enabled = true;
                Ok(true)
            })?;
            self.start_locked(&mut runtime).await?;
        } else {
            // 即便磁盘失败也先停止服务，界面明确提示暂停偏好未保存。
            let save = {
                let mut state = self.desktop.write().unwrap();
                state.desired_enabled = false;
                self.profile.save_desktop(&state)
            };
            let stopped = self.stop_locked(&mut runtime).await;
            save?;
            stopped?;
        }
        Ok(self.status())
    }
    pub async fn configure(&self, mut config: BridgeConfig) -> Result<(), String> {
        if !self.api.legacy_api_enabled() {
            return Err("请先在「设置 → 兼容性」开启旧版 /api 接口".into());
        }
        if self.profile.is_development() {
            config.port = 18795;
        }
        if config.port == 0 {
            return Err("端口必须在 1–65535 之间".into());
        }
        if config.roots.keys().any(|k| {
            k.is_empty()
                || k.len() > 64
                || k.contains(['/', '\\', ':'])
                || k.chars().any(char::is_control)
        }) {
            return Err("目录别名不能为空或包含路径分隔符".into());
        }
        if config.roots.is_empty() {
            return Err("至少保留一个开放目录".into());
        }
        config.ensure_roots().map_err(|e| e.to_string())?;
        self.profile.validate_config_scope(&config)?;
        let mut runtime = self.runtime.lock().await;
        let old = self.api.config_snapshot();
        let resume = self.desktop.read().unwrap().desired_enabled;
        if runtime.api_task.is_some() {
            self.stop_locked(&mut runtime).await?;
        }
        if let Err(e) = self.api.update_config(config) {
            if resume {
                let _ = self.start_locked(&mut runtime).await;
            }
            return Err(e);
        }
        self.legacy_config_loaded.store(true, Ordering::Relaxed);
        if !self.initialized.load(Ordering::Relaxed) {
            if !self.profile.token_path().exists() {
                token::save(&self.profile.token_path(), &token::generate())
                    .map_err(|_| "初始化令牌失败，请重试")?;
            }
            let loaded = token::load(&self.profile.token_path()).map_err(|_| "无法读取本机令牌")?;
            self.api.set_token(loaded.clone());
            self.logs.protect_secret(&loaded);
            self.initialized.store(true, Ordering::Relaxed);
            *self.setup_error.write().unwrap() = None;
        }
        if resume && let Err(e) = self.start_locked(&mut runtime).await {
            let _ = self.stop_locked(&mut runtime).await;
            if self.api.update_config(old).is_ok() {
                let _ = self.start_locked(&mut runtime).await;
            }
            return Err(format!("新配置未能启用，已尝试恢复旧配置：{e}"));
        }
        self.logs
            .runtime_entry("info", "文件配置已保存；开放目录未被删除");
        Ok(())
    }
    pub async fn set_provider(&self, provider: ProviderSettings) -> Result<(), String> {
        crate::tunnel::validate_provider(&provider)?;
        let mut runtime = self.runtime.lock().await;
        let previous = self.desktop.read().unwrap().clone();
        if previous.provider == provider {
            return Ok(());
        }
        if runtime.api_task.is_some() {
            self.stop_locked(&mut runtime).await?;
        }
        if let Err(e) = self.update_desktop(|state| {
            state.provider = provider;
            Ok(true)
        }) {
            if previous.desired_enabled {
                let _ = self.start_locked(&mut runtime).await;
            }
            return Err(e);
        }
        if previous.desired_enabled
            && let Err(e) = self.start_locked(&mut runtime).await
        {
            let _ = self.stop_locked(&mut runtime).await;
            self.update_desktop(|state| {
                state.provider = previous.provider;
                Ok(true)
            })?;
            let restored = self.start_locked(&mut runtime).await;
            return Err(format!(
                "切换失败：{e}；{}",
                if restored.is_ok() {
                    "原连接已恢复"
                } else {
                    "原连接恢复失败，请检查运行日志"
                }
            ));
        }
        Ok(())
    }
    pub async fn save_window_preferences(
        &self,
        close_to_tray: Option<bool>,
        start_minimized: Option<bool>,
    ) -> Result<(), String> {
        let _operation = self.runtime.lock().await;
        self.update_desktop(|state| {
            if let Some(value) = close_to_tray {
                state.close_to_tray = value;
            }
            if let Some(value) = start_minimized {
                state.start_minimized = value;
            }
            Ok(true)
        })?;
        Ok(())
    }
    pub async fn save_language(&self, language: Language) -> Result<(), String> {
        let _operation = self.runtime.lock().await;
        self.update_desktop(|state| {
            state.language = language;
            Ok(true)
        })?;
        Ok(())
    }
    pub async fn save_device_name(
        &self,
        name: String,
        update_muse: bool,
    ) -> Result<Option<DeviceNameUpdate>, String> {
        if !valid_device_name(&name) {
            return Err(
                "请输入 1–32 个字符，可用文字、0–9、空格、连字符和下划线，首尾不能有空格。".into(),
            );
        }
        let mut receipt = None;
        let changed = self.update_desktop(|state| {
            if state.device_name == name {
                receipt = state.device_name_update.clone();
                return Ok(false);
            }
            // 保留无法读取的状态文件，等待用户修复。
            self.profile.load_desktop()?;
            let pending = state
                .device_name_update
                .as_ref()
                .is_some_and(|item| item.pending);
            receipt = (update_muse || pending).then(|| DeviceNameUpdate {
                id: token::generate(),
                pending: true,
            });
            state.device_name = name;
            state.device_name_update = receipt.clone();
            Ok(true)
        })?;
        if changed {
            self.exec.bump_external_event();
            self.status.send_modify(|_| {});
        }
        Ok(receipt)
    }
    pub(crate) fn confirm_device_name(&self, id: &str) -> Result<bool, String> {
        let mut matched = false;
        let changed = self.update_desktop(|state| {
            let Some(receipt) = state
                .device_name_update
                .as_mut()
                .filter(|item| token::constant_time_eq(&item.id, id))
            else {
                return Ok(false);
            };
            matched = true;
            let pending = receipt.pending;
            receipt.pending = false;
            Ok(pending)
        })?;
        if changed {
            self.status.send_modify(|_| {});
        }
        Ok(matched)
    }
    pub(crate) fn attach_approval_notifier(
        &self,
        notifier: Arc<dyn Fn(ApprovalEvent) + Send + Sync>,
    ) {
        self.exec.attach_notifier(notifier);
    }

    pub async fn set_exec_enabled(&self, enabled: bool) -> Result<(), String> {
        if enabled && !cfg!(windows) {
            return Err("本机命令执行仅支持 Windows".into());
        }
        let _operation = self.runtime.lock().await;
        self.update_desktop(|state| {
            state.exec_enabled = enabled;
            Ok(true)
        })?;
        self.exec.set_enabled(enabled);
        self.logs.runtime_entry(
            "info",
            if enabled {
                "命令执行能力已开启（默认运行于写受限沙箱）"
            } else {
                "命令执行能力已关闭，待审批项与运行中任务已中止"
            },
        );
        self.status.send_modify(|_| {});
        Ok(())
    }

    pub async fn set_legacy_api_enabled(&self, enabled: bool) -> Result<(), String> {
        let _access_update = self.access_update.lock().await;
        let mut runtime = self.runtime.lock().await;
        if enabled {
            if let Some(error) = self.setup_error.read().unwrap().clone() {
                return Err(error);
            }
            if !self.legacy_config_loaded.load(Ordering::Relaxed) {
                let Some(policy) = self.access.policy().filter(|policy| {
                    policy.mode == ScopeMode::Folders
                        && policy.read == GrantScope::Folders
                        && !policy.roots.is_empty()
                }) else {
                    return Err(
                        "请先在「文件权限」保存指定文件夹授权（旧版 /api 仅支持指定文件夹）".into(),
                    );
                };
                let mut config = BridgeConfig {
                    port: self.api.config_snapshot().port,
                    roots: policy.roots.clone(),
                    read_only: true,
                };
                if self.profile.is_development() {
                    config.port = 18795;
                }
                config.ensure_roots().map_err(|e| e.to_string())?;
                self.profile.validate_config_scope(&config)?;
                self.api.update_config(config)?;
                self.legacy_config_loaded.store(true, Ordering::Relaxed);
            }
            let token_value = if self.profile.token_path().exists() {
                token::load(&self.profile.token_path())
                    .map_err(|_| "无法读取本机令牌，请检查 token 文件。".to_string())?
            } else {
                let generated = token::generate();
                token::save(&self.profile.token_path(), &generated)
                    .map_err(|_| "初始化令牌失败，请重试".to_string())?;
                generated
            };
            self.update_desktop(|state| {
                state.legacy_api_enabled = true;
                Ok(true)
            })?;
            self.api.set_token(token_value.clone());
            self.logs.protect_secret(&token_value);
            self.initialized.store(true, Ordering::Relaxed);
            *self.setup_error.write().unwrap() = None;
            self.api.set_legacy_api_enabled(true);
            self.logs
                .runtime_entry("info", "旧版 /api 兼容接口已开启（使用独立文件令牌）");
            self.status.send_modify(|status| {
                status.public_verified = None;
            });
            return Ok(());
        }

        let should_pause = !self.access.agent_enabled()
            && (self.desktop.read().unwrap().desired_enabled || runtime.api_task.is_some());
        self.update_desktop(|state| {
            state.legacy_api_enabled = false;
            if should_pause {
                state.desired_enabled = false;
            }
            Ok(true)
        })?;
        self.api.set_legacy_api_enabled(false);
        self.logs.runtime_entry("info", "旧版 /api 兼容接口已关闭");
        if should_pause {
            self.stop_locked(&mut runtime).await.map_err(|error| {
                format!("旧版 /api 兼容接口已关闭，暂停连接时遇到问题：{error}")
            })?;
        } else {
            self.status.send_modify(|status| {
                status.public_verified = None;
            });
        }
        Ok(())
    }

    pub fn resolve_exec_approval(
        &self,
        id: &str,
        decision: ApprovalDecision,
    ) -> Result<bool, String> {
        if decision != ApprovalDecision::Deny && self.remote_approval.is_remote_only_active() {
            let language = self.desktop.read().unwrap().language;
            return Err(language
                .text(
                    "当前已设为「仅远程网页」审批，禁止在本机放行；请在远程审批台批准，或切回「优先远程」/关闭远程审批后再由本机放行。",
                    "Remote Web Only mode is active; local desktop approval is disabled. Approve from the remote console, or switch back to Remote Preferred / disable remote approval first.",
                    "現在「リモート画面のみ」モードのため、この PC からの許可は無効です。リモート承認コンソールから承認するか、「リモート優先」へ戻す／リモート承認をオフにしてください。",
                    "현재 '원격 웹 페이지만' 모드가 활성화되어 이 PC에서의 승인이 비활성화되어 있습니다. 원격 승인 콘솔에서 승인하거나 '원격 우선'으로 전환 / 원격 승인을 끈 뒤 진행하세요.",
                )
                .to_owned());
        }
        let handled = self.exec.resolve_approval(id, decision)?;
        if handled {
            self.status.send_modify(|_| {});
        }
        Ok(handled)
    }

    pub fn revoke_exec_sessions(&self) {
        self.exec.revoke_sessions();
        self.logs
            .runtime_entry("info", "已收回所有项目会话执行授权");
        self.status.send_modify(|_| {});
    }

    pub(crate) fn remote_host_name(&self) -> String {
        let desktop = self.desktop.read().unwrap();
        if !desktop.device_name.trim().is_empty() {
            return desktop.device_name.trim().to_owned();
        }
        suggested_device_name().unwrap_or_else(|| "MuseLink".to_owned())
    }

    pub(crate) fn language_code(&self) -> &'static str {
        self.desktop.read().unwrap().language.code()
    }

    pub(crate) fn exposure_mode(&self) -> &'static str {
        let provider = self.desktop.read().unwrap().provider.kind.clone();
        match provider {
            ProviderKind::TailscaleServe => "tailnet",
            ProviderKind::Tailscale | ProviderKind::CloudflareNamed => "public",
        }
    }

    pub(crate) fn exec_enabled(&self) -> bool {
        self.exec.is_enabled()
    }

    pub(crate) fn should_popup_local_desktop(&self) -> bool {
        self.remote_approval.should_popup_local_desktop()
    }

    pub(crate) fn pending_approval_count(&self) -> usize {
        self.exec.pending_approvals().len()
    }

    pub(crate) fn active_timed_grant_summary(&self) -> (usize, bool) {
        let grants = self.exec.active_timed_grants();
        let has_full = grants.iter().any(|g| g.tier == TimedGrantTier::Full);
        (grants.len(), has_full)
    }

    pub async fn set_remote_approval_config(
        &self,
        enabled: bool,
        mode: RemoteApprovalMode,
    ) -> Result<(), String> {
        if enabled && !cfg!(windows) {
            return Err("跨设备远程命令审批仅支持 Windows".into());
        }
        let _operation = self.runtime.lock().await;
        self.update_desktop(|state| {
            state.remote_approval_enabled = enabled;
            state.remote_approval_mode = mode;
            Ok(true)
        })?;
        self.remote_approval.set_config(enabled, mode);
        self.exec.set_remote_approval_ttl(enabled);
        self.logs.runtime_entry(
            "info",
            if enabled {
                "已开启跨设备远程审批控制台（独立于 Muse 令牌）"
            } else {
                "已关闭跨设备远程审批控制台，/approval 入口已停用"
            },
        );
        self.status.send_modify(|_| {});
        Ok(())
    }

    pub fn create_remote_pairing_code(&self, label: &str) -> Result<IssuedPairingCode, String> {
        let issued = self.remote_approval.create_pairing_code(label)?;
        self.logs
            .runtime_entry("info", "已生成 3 分钟一次性远程审批配对码");
        Ok(issued)
    }

    pub fn cancel_remote_pairing_code(&self) {
        self.remote_approval.cancel_pairing_code();
    }

    pub fn update_remote_approval_device_note(
        &self,
        device_id: &str,
        note: &str,
        icon: Option<&str>,
    ) -> Result<bool, String> {
        let updated = self
            .remote_approval
            .update_device_note(device_id, note, icon)?;
        if updated {
            self.logs
                .runtime_entry("info", &format!("已更新远程审批设备信息（{device_id}）"));
        }
        Ok(updated)
    }

    pub fn revoke_remote_approval_device(&self, device_id: &str) -> Result<bool, String> {
        let removed = self.remote_approval.revoke_device(device_id)?;
        if removed {
            self.logs
                .runtime_entry("info", &format!("已解绑远程审批设备（{device_id}）"));
        }
        Ok(removed)
    }

    pub fn revoke_all_remote_approval_devices(&self) -> Result<usize, String> {
        let count = self.remote_approval.revoke_all_devices()?;
        if count > 0 {
            self.logs
                .runtime_entry("info", &format!("已撤销全部 {count} 台远程审批设备"));
        }
        Ok(count)
    }

    pub fn set_remote_approval_pin(&self, pin: &str) -> Result<(), String> {
        self.remote_approval.set_pin(pin)?;
        self.logs
            .runtime_entry("info", "已更新跨设备远程审批独立 PIN");
        Ok(())
    }

    pub fn clear_remote_approval_pin(&self) -> Result<(), String> {
        self.remote_approval.clear_pin()?;
        self.logs
            .runtime_entry("info", "已移除跨设备远程审批独立 PIN");
        Ok(())
    }

    pub fn grant_timed_auto_approve(
        &self,
        token_id: &str,
        tier: TimedGrantTier,
        duration_sec: u64,
    ) -> Result<TimedGrantView, String> {
        let view = self.exec.grant_timed_auto_approve(
            token_id,
            tier,
            duration_sec,
            ApprovalActor::LocalDesktop,
        )?;
        self.logs.runtime_entry(
            "warning",
            &format!(
                "已为 {} 开启限时免审批（档位：{}，时长：{} 秒，仅存内存）",
                view.token_label,
                tier.as_str(),
                duration_sec
            ),
        );
        self.status.send_modify(|_| {});
        Ok(view)
    }

    pub fn revoke_timed_auto_approve(&self, token_id: &str, abort_running: bool) -> bool {
        let changed =
            self.exec
                .revoke_timed_grant(token_id, abort_running, ApprovalActor::LocalDesktop);
        if changed {
            self.logs
                .runtime_entry("info", "已收回指定令牌的限时免审批授权");
            self.status.send_modify(|_| {});
        }
        changed
    }

    pub fn revoke_all_timed_auto_approve(&self, abort_running: bool) -> usize {
        let count = self
            .exec
            .revoke_all_timed_grants(abort_running, ApprovalActor::LocalDesktop);
        if count > 0 {
            self.logs
                .runtime_entry("info", "已收回全部限时免审批授权并中止运行中任务");
            self.status.send_modify(|_| {});
        }
        count
    }

    pub(crate) fn disable_agent_token_emergency(
        &self,
        token_id: &str,
        actor: &str,
    ) -> Result<bool, String> {
        let changed = self.access.disable_agent_token_only(token_id)?;
        if let Some(label) = changed {
            self.exec
                .abort_token(token_id, "Muse 专用令牌已被远程审批台紧急停用");
            self.logs.runtime_entry(
                "warning",
                &format!("远程审批台（{actor}）已紧急停用 Muse 令牌：{label}"),
            );
            self.status.send_modify(|_| {});
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn shutdown(&self) {
        {
            let mut runtime = self.runtime.lock().await;
            let _ = self.stop_locked(&mut runtime).await;
        }
        let access = self.access.clone();
        let _ = tokio::task::spawn_blocking(move || {
            access.clear_pending_secrets();
            access.flush_token_metadata();
            access.shutdown_index();
        })
        .await;
    }

    pub fn prewarm_file_search(&self) {
        let access = self.access.clone();
        tauri::async_runtime::spawn_blocking(move || access.prewarm_search());
    }
    pub async fn suspend_for_update(&self) -> Result<(), String> {
        {
            let mut runtime = self.runtime.lock().await;
            self.maintenance.store(true, Ordering::Relaxed);
            if let Err(error) = self.stop_locked(&mut runtime).await {
                self.maintenance.store(false, Ordering::Relaxed);
                return Err(error);
            }
        }
        let access = self.access.clone();
        let _ = tokio::task::spawn_blocking(move || access.suspend_index_for_update()).await;
        Ok(())
    }
    pub async fn resume_after_update_failure(&self) {
        {
            let mut runtime = self.runtime.lock().await;
            self.maintenance.store(false, Ordering::Relaxed);
            if self.desktop.read().unwrap().desired_enabled {
                let _ = self.start_locked(&mut runtime).await;
            }
        }
        self.prewarm_file_search();
    }
    pub fn mark_public_result(
        &self,
        expected: &TunnelStatus,
        success: bool,
        note: &str,
    ) -> Result<(), String> {
        self.record_public_result(expected, |status| {
            status.public_verified = Some(success);
            status.note = note.into();
        })
    }

    fn reset_agent_public_result(&self) {
        self.status.send_if_modified(|status| {
            let verified = status.agent_public_verified.take().is_some();
            let probe_at = status.agent_probe_at.take().is_some();
            verified || probe_at
        });
    }

    pub async fn mark_agent_public_result(
        &self,
        expected: &TunnelStatus,
        token_version: Option<&str>,
        policy: &AccessPolicy,
        success: bool,
    ) -> Result<(), String> {
        let _update = self.access_update.lock().await;
        if self.access.policy().as_ref() != Some(policy)
            || !self.access.agent_ready()
            || self.access.agent_token_version().as_deref() != token_version
        {
            return Err("授权或令牌在测试期间已变化，请重新测试".into());
        }
        self.record_public_result(expected, |status| {
            status.agent_probe_at = Some(now_iso());
            status.agent_public_verified = Some(success);
        })
    }

    fn record_public_result(
        &self,
        expected: &TunnelStatus,
        record: impl FnOnce(&mut TunnelStatus),
    ) -> Result<(), String> {
        let saved = self.status.send_if_modified(|status| {
            if status.url != expected.url
                || status.api_port != expected.api_port
                || !status.api_up
                || !status.funnel_up
            {
                return false;
            }
            record(status);
            true
        });
        saved
            .then_some(())
            .ok_or_else(|| "连接在测试期间已变化，请重新测试当前入口".into())
    }
}
fn suggested_device_name() -> Option<String> {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok()?;
    #[cfg(unix)]
    let name = {
        let mut bytes = [0u8; 256];
        if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
            return None;
        }
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..end])
            .ok()?
            .split('.')
            .next()?
            .to_owned()
    };
    valid_device_name(&name).then_some(name)
}

fn initialization_files_absent(profile: &RuntimeProfile) -> bool {
    [profile.config_path(), profile.token_path()]
        .into_iter()
        .all(|path| matches!(path.try_exists(), Ok(false)))
}

async fn probe_owned_api(port: u16, token: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(3),async{
        let mut connection=tokio::net::TcpStream::connect(("127.0.0.1",port)).await?;
        connection.write_all(format!("GET /api/health?compact=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        let mut bytes=Vec::new();connection.take(16384).read_to_end(&mut bytes).await?;
        let response=String::from_utf8_lossy(&bytes);
        let body=response.split_once("\r\n\r\n").map(|(_,b)|b).unwrap_or("");
        let valid=serde_json::from_str::<Value>(body).ok().is_some_and(|v|v["ok"]==true&&v["version"]=="0.3");
        Ok::<bool,std::io::Error>(response.starts_with("HTTP/1.1 200")&&valid)
    }).await.ok().and_then(Result::ok).unwrap_or(false)
}

async fn probe_owned_agent_api(port: u16, token: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut connection = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        connection
            .write_all(
                format!(
                    "GET /agent/v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut bytes = Vec::new();
        connection.take(16384).read_to_end(&mut bytes).await?;
        let response = String::from_utf8_lossy(&bytes);
        let body = response.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        let valid = serde_json::from_str::<Value>(body)
            .ok()
            .is_some_and(|v| api::matches_agent_health(&v));
        Ok::<bool, std::io::Error>(response.starts_with("HTTP/1.1 200") && valid)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> RuntimeProfile {
        RuntimeProfile {
            kind: crate::profile::ProfileKind::Development,
            home: std::env::temp_dir().join(format!("muse-service-{}", token::generate())),
            onboarding_qa: false,
        }
    }
    #[tokio::test]
    async fn device_name_preserves_legacy_state_and_rejects_invalid_saves() {
        let profile = profile();
        profile.initialize_development().unwrap();
        std::fs::write(
            profile.state_path(),
            r#"{"start_minimized":true,"extra":"keep"}"#,
        )
        .unwrap();
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        assert!(controller.snapshot().desktop.device_name.is_empty());

        let name = "测试笔记本 2_A-𠀀";
        assert!(
            controller
                .save_device_name(name.into(), false)
                .await
                .unwrap()
                .is_none()
        );
        controller.save_language(Language::English).await.unwrap();
        let saved = std::fs::read_to_string(profile.state_path()).unwrap();
        for invalid in [
            "",
            " leading",
            "trailing ",
            "bad/name",
            "bad\nname",
            "bad😃",
            &"机".repeat(33),
        ] {
            assert!(
                controller
                    .save_device_name(invalid.into(), false)
                    .await
                    .is_err()
            );
        }
        assert!(valid_device_name(&"𠀀".repeat(32)));
        assert_eq!(controller.snapshot().desktop.device_name, name);
        assert_eq!(
            std::fs::read_to_string(profile.state_path()).unwrap(),
            saved
        );
        assert_eq!(
            serde_json::from_str::<Value>(&saved).unwrap()["extra"],
            "keep"
        );
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        let state = reopened.snapshot().desktop;
        assert_eq!(state.device_name, name);
        assert_eq!(state.language, Language::English);
        assert!(state.start_minimized);
        assert!(state.close_to_tray);
        drop(reopened);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn muse_can_confirm_only_the_current_rename_with_its_own_credential() {
        let profile = profile();
        profile.initialize_development().unwrap();
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("fixture".into(), profile.home.join("files"))].into(),
                read: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        let issued = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap();
        let previous = controller
            .save_device_name("笔记本".into(), true)
            .await
            .unwrap()
            .unwrap();
        let current = controller
            .save_device_name("工作笔记本".into(), true)
            .await
            .unwrap()
            .unwrap();
        let agent = issued.secret;
        let legacy = controller.api.token();
        let port = controller.toggle(true).await.unwrap().api_port;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let confirm = |id: &str, credential: &str| {
            client
                .post(format!(
                    "http://127.0.0.1:{port}/agent/v1/device-name/confirm"
                ))
                .bearer_auth(credential)
                .header("Content-Type", "application/json")
                .body(json!({"update_id": id}).to_string())
                .send()
        };
        assert_eq!(confirm(&current.id, &legacy).await.unwrap().status(), 401);
        assert_eq!(confirm(&previous.id, &agent).await.unwrap().status(), 409);
        assert!(
            profile
                .load_desktop()
                .unwrap()
                .device_name_update
                .unwrap()
                .pending
        );
        assert_eq!(confirm(&current.id, &agent).await.unwrap().status(), 200);
        assert_eq!(confirm(&current.id, &agent).await.unwrap().status(), 200);
        let stored = profile.load_desktop().unwrap();
        assert_eq!(stored.device_name, "工作笔记本");
        assert!(!stored.device_name_update.unwrap().pending);
        controller.shutdown().await;
        drop(controller);
        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert!(
            !reopened
                .snapshot()
                .desktop
                .device_name_update
                .unwrap()
                .pending
        );
        drop(reopened);
        std::fs::remove_dir_all(profile.home).unwrap();
    }

    #[tokio::test]
    async fn fresh_setup_is_distinct_from_repair_and_token_version_survives_restart() {
        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let first = controller.snapshot();
        assert!(first.fresh_setup && !first.initialized);
        assert!(first.file_token_version.is_none());
        assert!(!first.legacy_api_enabled && !first.legacy_api_can_enable);
        assert!(profile.home.join("files/hello.txt").is_file());

        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("qa".into(), profile.home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        assert!(!controller.snapshot().initialized);
        assert!(controller.snapshot().legacy_api_can_enable);
        controller.set_legacy_api_enabled(true).await.unwrap();
        let saved = controller.snapshot();
        assert!(saved.initialized && !saved.fresh_setup && saved.legacy_api_enabled);
        assert!(saved.file_token_version.is_some());
        controller.shutdown().await;
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert!(reopened.snapshot().legacy_api_enabled);
        assert_eq!(
            reopened.snapshot().file_token_version,
            saved.file_token_version
        );
        reopened.rotate_file_token().await.unwrap();
        assert_ne!(
            reopened.snapshot().file_token_version,
            saved.file_token_version
        );
        reopened.shutdown().await;
        drop(reopened);

        std::fs::write(profile.config_path(), "invalid config").unwrap();
        let broken = ServiceController::open_inner(profile.clone(), Some(0));
        let snapshot = broken.snapshot();
        assert!(!snapshot.fresh_setup && !snapshot.initialized);
        assert!(snapshot.setup_error.unwrap().contains("config.json"));
        broken.shutdown().await;
        drop(broken);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn agent_only_setup_serves_authorized_files_and_revokes_without_a_legacy_token() {
        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Full,
                search: GrantScope::AllLocal,
                read: GrantScope::AllLocal,
                write: GrantScope::AllLocal,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        assert!(!controller.snapshot().connection_configured);
        let issued = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap();
        let key = issued.secret;
        assert!(controller.snapshot().connection_configured && controller.snapshot().agent_ready);
        assert!(!profile.token_path().exists());
        let started = controller.toggle(true).await.unwrap();
        assert!(started.api_up);
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{}", started.api_port);

        let desktop: Value = client
            .get(format!("{origin}/agent/v1/locations/desktop"))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(desktop["root"], "test-disk");
        assert_eq!(desktop["path"], "");
        let search: Value = client
            .post(format!("{origin}/agent/v1/search"))
            .bearer_auth(&key)
            .json(&json!({"name": "hello.txt"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(search["hits"][0]["root"], "test-disk");
        assert_eq!(search["hits"][0]["path"], "hello.txt");

        controller
            .rotate_agent_token(&issued.token.id)
            .await
            .unwrap();
        let obsolete = client
            .get(format!("{origin}/agent/v1/roots"))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(obsolete.status(), reqwest::StatusCode::UNAUTHORIZED);
        controller.revoke_all_agent_tokens().await.unwrap();
        assert!(!controller.snapshot().agent_enabled && !controller.status().api_up);
        controller.shutdown().await;
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert!(!reopened.snapshot().agent_enabled && !reopened.desktop_state().desired_enabled);
        assert!(!profile.token_path().exists());
        reopened.shutdown().await;
        drop(reopened);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn full_access_can_initialize_and_search_without_a_legacy_token() {
        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let policy = AccessPolicy {
            mode: ScopeMode::Full,
            search: GrantScope::AllLocal,
            ..AccessPolicy::default()
        };
        controller.save_file_access(policy.clone()).await.unwrap();
        let snapshot = controller.snapshot();
        assert!(snapshot.access_configured && !snapshot.initialized && !snapshot.fresh_setup);
        assert!(snapshot.setup_error.is_none());
        assert!(!profile.token_path().exists());
        let result = controller
            .search_local_files(SearchRequest {
                name: "hello".into(),
                ..SearchRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].root, "test-disk");
        controller.shutdown().await;
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert_eq!(reopened.snapshot().file_access, Some(policy));
        assert!(reopened.snapshot().setup_error.is_none());
        reopened
            .save_file_access(AccessPolicy::default())
            .await
            .unwrap();
        assert!(
            reopened
                .search_local_files(SearchRequest::default())
                .await
                .is_err()
        );
        reopened.shutdown().await;
        drop(reopened);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn folders_can_bootstrap_legacy_but_full_mode_does_not_expand_it() {
        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let folders = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: [("files".into(), profile.home.join("files"))].into(),
            folder_grants: None,
            disks: None,
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
        };
        controller.save_file_access(folders.clone()).await.unwrap();
        assert!(!controller.snapshot().initialized);
        assert!(!profile.config_path().exists());
        assert!(!profile.token_path().exists());
        controller.set_legacy_api_enabled(true).await.unwrap();
        assert!(controller.snapshot().initialized);
        assert!(!controller.api.file_view().read_only);
        let full = AccessPolicy {
            mode: ScopeMode::Full,
            search: GrantScope::AllLocal,
            read: GrantScope::AllLocal,
            ..AccessPolicy::default()
        };
        assert!(controller.save_file_access(full.clone()).await.is_err());
        assert_eq!(controller.snapshot().file_access.as_ref(), Some(&folders));
        controller
            .save_file_access_edit(
                full,
                Some(FileAccessEdit {
                    expected_mode: Some(ScopeMode::Folders),
                    enable_all_operations: true,
                }),
            )
            .await
            .unwrap();
        let narrowed = controller.api.file_view();
        assert_eq!(narrowed.roots, folders.roots);
        assert!(narrowed.read_only);
        controller
            .save_file_access(AccessPolicy::default())
            .await
            .unwrap();
        assert!(controller.api.file_view().roots.is_empty());
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn switching_to_folders_keeps_only_the_saved_file_permissions() {
        use crate::core::access::FolderGrant;

        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let inside = profile.home.join("files/inside");
        let restricted = inside.join("restricted");
        let outside = profile.home.join("outside");
        std::fs::create_dir_all(&restricted).unwrap();
        std::fs::create_dir(&outside).unwrap();

        let initial = AccessPolicy {
            mode: ScopeMode::Full,
            roots: [
                ("inside".into(), inside.clone()),
                ("restricted".into(), restricted.clone()),
                ("outside".into(), outside.clone()),
            ]
            .into(),
            disks: Some(["test-disk".into()].into()),
            folder_grants: Some(
                [
                    (
                        "inside".into(),
                        FolderGrant {
                            search: true,
                            ..Default::default()
                        },
                    ),
                    ("restricted".into(), FolderGrant::default()),
                    (
                        "outside".into(),
                        FolderGrant {
                            search: true,
                            ..Default::default()
                        },
                    ),
                ]
                .into(),
            ),
            search: GrantScope::Folders,
            read: GrantScope::Off,
            write: GrantScope::AllLocal,
        };
        controller.save_file_access(initial.clone()).await.unwrap();

        let mut folders = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: initial.roots.clone(),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            ..Default::default()
        };
        let denied_change = AccessPolicy {
            roots: [("outside".into(), outside.clone())].into(),
            search: GrantScope::Off,
            ..folders.clone()
        };
        assert!(controller.save_file_access(denied_change).await.is_err());
        assert_eq!(controller.snapshot().file_access.as_ref(), Some(&initial));

        folders.roots.remove("restricted");
        folders.roots.insert("renamed".into(), restricted);
        let switch = Some(FileAccessEdit {
            expected_mode: Some(ScopeMode::Full),
            enable_all_operations: false,
        });
        controller
            .save_file_access_edit(folders.clone(), switch)
            .await
            .unwrap();
        assert_eq!(
            controller
                .save_file_access_edit(folders.clone(), switch)
                .await,
            Err("文件权限已变更，请检查后重新保存。".into())
        );
        let token = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap()
            .secret;
        let port = controller.toggle(true).await.unwrap().api_port;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://127.0.0.1:{port}/agent/v1");
        let roots = || {
            client
                .get(format!("{base}/roots"))
                .bearer_auth(&token)
                .send()
        };
        let write = |root| {
            client
                .post(format!("{base}/write"))
                .bearer_auth(&token)
                .json(&json!({"root": root, "path": "sample.txt", "content": "fixture"}))
                .send()
        };
        let reply = roots().await.unwrap().error_for_status().unwrap();
        let reply = reply.json::<serde_json::Value>().await.unwrap();
        assert_eq!(
            reply["roots"],
            json!({"search": ["inside", "outside"], "read": [], "write": ["inside", "renamed"]})
        );
        assert_eq!(write("outside").await.unwrap().status(), 403);
        assert!(!outside.join("sample.txt").exists());
        assert_eq!(write("inside").await.unwrap().status(), 200);
        assert_eq!(
            std::fs::read_to_string(inside.join("sample.txt")).unwrap(),
            "fixture"
        );

        controller
            .save_file_access_edit(
                folders,
                Some(FileAccessEdit {
                    expected_mode: Some(ScopeMode::Folders),
                    enable_all_operations: true,
                }),
            )
            .await
            .unwrap();
        assert_eq!(write("outside").await.unwrap().status(), 200);
        assert_eq!(
            std::fs::read_to_string(outside.join("sample.txt")).unwrap(),
            "fixture"
        );
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn first_muse_grant_preserves_existing_legacy_read_only() {
        use crate::core::access::Operation;

        let profile = profile();
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let config = controller.api.config_snapshot();
        assert!(controller.snapshot().initialized);
        assert!(config.read_only);
        assert!(controller.access.policy().is_none());

        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: config.roots.clone(),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            ..AccessPolicy::default()
        };
        controller.save_file_access(policy.clone()).await.unwrap();
        controller.shutdown().await;
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert_eq!(reopened.api.file_view().roots, config.roots);
        assert!(reopened.api.file_view().read_only);
        assert_eq!(reopened.access.policy().as_ref(), Some(&policy));
        assert!(
            reopened
                .access
                .resolve_agent_target(Operation::Write, "development", "sample.txt")
                .is_ok()
        );
        reopened.shutdown().await;
        drop(reopened);
        std::fs::remove_dir_all(profile.home).unwrap();
    }

    #[tokio::test]
    async fn legacy_http_checks_each_folders_write_permission_and_revocation() {
        use crate::core::access::FolderGrant;

        let mut profile = profile();
        profile.onboarding_qa = true;
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let input = profile.home.join("files/input");
        let output = profile.home.join("files/output");
        std::fs::create_dir(&input).unwrap();
        std::fs::create_dir(&output).unwrap();
        let mut policy = AccessPolicy {
            mode: ScopeMode::Folders,
            disks: None,
            roots: [
                ("input".into(), input.clone()),
                ("output".into(), output.clone()),
            ]
            .into(),
            folder_grants: Some(
                [
                    (
                        "input".into(),
                        FolderGrant {
                            search: true,
                            read: true,
                            write: false,
                        },
                    ),
                    (
                        "output".into(),
                        FolderGrant {
                            search: true,
                            read: true,
                            write: true,
                        },
                    ),
                ]
                .into(),
            ),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
        };
        controller.save_file_access(policy.clone()).await.unwrap();
        controller.set_legacy_api_enabled(true).await.unwrap();
        let status = controller.toggle(true).await.unwrap();
        let url = format!("http://127.0.0.1:{}/api/write", status.api_port);
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let token = controller.api.token();
        let write = |root| {
            client
                .post(&url)
                .bearer_auth(&token)
                .json(&json!({
                    "root": root, "path": "sample.txt", "content": "fixture"
                }))
                .send()
        };
        assert_eq!(write("input").await.unwrap().status(), 403);
        assert!(!input.join("sample.txt").exists());
        assert_eq!(write("output").await.unwrap().status(), 200);
        assert_eq!(
            std::fs::read_to_string(output.join("sample.txt")).unwrap(),
            "fixture"
        );
        policy
            .folder_grants
            .as_mut()
            .unwrap()
            .get_mut("output")
            .unwrap()
            .write = false;
        controller.save_file_access(policy).await.unwrap();
        assert_eq!(write("output").await.unwrap().status(), 403);
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(profile.home).unwrap();
    }
    #[tokio::test]
    async fn pause_and_shutdown_wait_for_a_request_already_receiving_its_body() {
        for exit in [false, true] {
            let profile = profile();
            let home = profile.home.clone();
            let controller = ServiceController::open_inner(profile, Some(0));
            assert!(controller.snapshot().legacy_api_enabled);
            let mut config = controller.api.config_snapshot();
            config.read_only = false;
            let (root, path) = config.roots.first_key_value().unwrap();
            let target = path.join("pending.txt");
            std::fs::write(&target, "old").unwrap();
            let body =
                json!({"root":root,"path":"pending.txt","content":"replacement"}).to_string();
            controller.configure(config).await.unwrap();
            let started = controller.toggle(true).await.unwrap();
            let before = controller.api.stats_snapshot()["total"].clone();
            let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", started.api_port))
                .await
                .unwrap();
            let headers = format!(
                "POST /api/write HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                controller.api.token(),
                body.len()
            );
            tcp.write_all(headers.as_bytes()).await.unwrap();
            let (partial, end) = body.as_bytes().split_at(body.len() - 1);
            tcp.write_all(partial).await.unwrap();
            let wait_for_file_request = async {
                while controller.api.stats_snapshot()["total"] == before {
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(1), wait_for_file_request)
                .await
                .unwrap();
            assert_eq!(controller.api.stats_snapshot()["file_activity"]["total"], 0);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");

            let mut status = controller.subscribe();
            let stop = tokio::spawn({
                let controller = controller.clone();
                async move {
                    if exit {
                        controller.exiting.store(true, Ordering::SeqCst);
                        controller.shutdown().await;
                    } else {
                        controller.toggle(false).await.unwrap();
                    }
                }
            });
            tokio::time::timeout(
                Duration::from_secs(1),
                status.wait_for(|s| s.health == Health::Stopping),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(!stop.is_finished());
            tcp.write_all(end).await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(1), tcp.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200"));
            stop.await.unwrap();
            assert!(!probe_owned_api(started.api_port, &controller.api.token()).await);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "replacement");
            assert_eq!(controller.desktop_state().desired_enabled, exit);
            drop(controller);
            std::fs::remove_dir_all(home).unwrap();
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn old_exec_preference_cannot_advertise_an_unsupported_runtime() {
        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let mut desktop = profile.load_desktop().unwrap();
        desktop.exec_enabled = true;
        profile.save_desktop(&desktop).unwrap();
        let controller = ServiceController::open_inner(profile, Some(0));
        let snapshot = controller.snapshot();
        assert!(!snapshot.exec_supported);
        assert!(!snapshot.exec_enabled);
        assert!(!snapshot.exec_available);
        assert!(!snapshot.capabilities.tools.contains(&"exec"));
        assert!(controller.set_exec_enabled(true).await.is_err());
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn exec_availability_requires_readable_and_writable_scope() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        let read_only_policy = AccessPolicy {
            mode: ScopeMode::Full,
            read: GrantScope::AllLocal,
            ..Default::default()
        };
        controller.save_file_access(read_only_policy).await.unwrap();
        controller.set_agent_access(true).await.unwrap();
        controller.set_exec_enabled(true).await.unwrap();

        let snapshot = controller.snapshot();
        assert!(snapshot.exec_supported);
        assert!(snapshot.exec_enabled);
        assert!(!snapshot.exec_available);
        assert!(!snapshot.capabilities.tools.contains(&"exec"));

        let read_write_policy = AccessPolicy {
            mode: ScopeMode::Full,
            read: GrantScope::AllLocal,
            write: GrantScope::AllLocal,
            ..Default::default()
        };
        controller
            .save_file_access(read_write_policy)
            .await
            .unwrap();
        let snapshot = controller.snapshot();
        assert!(snapshot.exec_enabled);
        assert!(snapshot.exec_available);
        assert!(snapshot.capabilities.tools.contains(&"exec"));

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn supervisor_recovers_after_six_failures_and_preserves_manual_mapping() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        let port = controller.toggle(true).await.unwrap().api_port;
        let mut tools_profile = profile;
        tools_profile.kind = crate::profile::ProfileKind::Production;
        let online = Arc::new(AtomicBool::new(false));
        let mut tunnel = TunnelManager::new(tools_profile);
        tunnel.test_cli = Some(Box::new({
            let online = online.clone();
            move |args| {
                assert_eq!(args, ["funnel", "status", "--json"]);
                if !online.load(Ordering::Acquire) {
                    return Err("test network offline".into());
                }
                Ok(serde_json::json!({
                    "TCP": {"443": {"HTTPS": true}},
                    "Web": {"fixture.ts.net:443": {"Handlers": {"/": {"Proxy": format!("http://127.0.0.1:{port}")}}}},
                    "AllowFunnel": {"fixture.ts.net:443": true}
                })
                .to_string())
            }
        }));
        controller.runtime.lock().await.tunnel = tunnel;
        for failures in 1..=6 {
            controller.supervise().await;
            assert_eq!(controller.runtime.lock().await.retries, failures);
            assert_eq!(
                supervisor_interval(failures).as_secs(),
                [15, 30, 60, 120, 120, 120][(failures - 1) as usize]
            );
        }
        online.store(true, Ordering::Release);
        controller.supervise().await;
        assert_eq!(controller.status().health, Health::Up);
        assert_eq!(controller.status().api_port, port);
        assert!(controller.runtime.lock().await.tunnel.is_borrowed());
        assert_eq!(controller.runtime.lock().await.retries, 0);
        controller.toggle(false).await.unwrap();
        controller.supervise().await;
        assert_eq!(controller.status().health, Health::Paused);
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn slow_observation_does_not_delay_controls_or_restore_old_state() {
        use crate::profile::ProviderKind;

        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));

        for action in ["pause", "switch", "exit"] {
            controller
                .set_provider(ProviderSettings::default())
                .await
                .unwrap();
            controller.toggle(true).await.unwrap();
            let (started, wait_for_probe) = tokio::sync::oneshot::channel();
            let (complete, pending) = tokio::sync::oneshot::channel();
            let probe = tokio::spawn({
                let controller = controller.clone();
                async move {
                    controller
                        .supervise_with(|_, _, _| async {
                            started.send(()).unwrap();
                            pending.await.unwrap()
                        })
                        .await;
                }
            });

            tokio::time::timeout(Duration::from_secs(2), wait_for_probe)
                .await
                .expect("periodic probe should start")
                .unwrap();
            let start = Instant::now();
            tokio::time::timeout(Duration::from_secs(2), async {
                match action {
                    "pause" => {
                        controller.toggle(false).await.unwrap();
                    }
                    "switch" => {
                        controller
                            .set_provider(ProviderSettings {
                                kind: ProviderKind::CloudflareNamed,
                                tunnel_id: "test-tunnel".into(),
                                hostname: "muse.example.com".into(),
                                ..ProviderSettings::default()
                            })
                            .await
                            .unwrap();
                    }
                    "exit" => {
                        controller.exiting.store(true, Ordering::SeqCst);
                        controller.shutdown().await;
                    }
                    _ => unreachable!(),
                }
            })
            .await
            .expect("control should finish while probe is pending");
            let current = controller.status();
            assert_eq!(current.api_up, action == "switch");
            eprintln!(
                "{action}: {:.2?} with the probe still pending",
                start.elapsed()
            );
            complete.send(Some(Err("stale probe".into()))).unwrap();
            probe.await.unwrap();
            assert_eq!(controller.status().health, current.health);
            assert_eq!(controller.status().note, current.note);
        }
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn public_result_survives_polling_but_cannot_cross_a_restart() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        let observation = TunnelObservation {
            cloudflare_diagnostic: None,
            configured: true,
            online: true,
            url: Some("https://test.ts.net".into()),
            note: "configured".into(),
        };
        controller.publish(
            Health::Up,
            true,
            observation.clone(),
            "configured".into(),
            1234,
        );
        let expected = controller.status();
        controller
            .mark_public_result(&expected, true, "verified")
            .unwrap();
        controller.publish(
            Health::Up,
            true,
            observation.clone(),
            "configured".into(),
            1234,
        );
        assert_eq!(controller.status().public_verified, Some(true));
        assert_eq!(controller.status().note, "verified");
        controller.publish(
            Health::Paused,
            false,
            Default::default(),
            "paused".into(),
            1234,
        );
        assert!(
            controller
                .mark_public_result(&expected, true, "stale")
                .is_err()
        );
        controller.publish(Health::Up, true, observation, "configured".into(), 1234);
        assert_eq!(controller.status().public_verified, None);
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn agent_public_result_is_separate_and_expires_on_credential_change() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("files".into(), home.join("files"))].into(),
                read: GrantScope::Folders,
                ..Default::default()
            })
            .await
            .unwrap();
        controller.set_agent_access(true).await.unwrap();
        let (_probe_secret, _probe_guard, token_version, policy) =
            controller.agent_probe_context().await.unwrap();
        let observation = TunnelObservation {
            cloudflare_diagnostic: None,
            configured: true,
            online: true,
            url: Some("https://test.ts.net".into()),
            note: "configured".into(),
        };
        controller.publish(
            Health::Up,
            true,
            observation.clone(),
            "configured".into(),
            1234,
        );
        let expected = controller.status();
        controller
            .mark_public_result(&expected, false, "legacy failed")
            .unwrap();
        controller
            .mark_agent_public_result(&expected, token_version.as_deref(), &policy, true)
            .await
            .unwrap();
        controller.publish(Health::Up, true, observation, "configured".into(), 1234);
        let verified = controller.status();
        assert_eq!(verified.agent_public_verified, Some(true));
        assert_eq!(verified.public_verified, Some(false));

        controller.set_agent_access(true).await.unwrap();
        assert_eq!(controller.status().agent_public_verified, None);
        assert!(
            controller
                .mark_agent_public_result(&expected, token_version.as_deref(), &policy, true)
                .await
                .is_err()
        );
        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }
    #[tokio::test]
    async fn failed_installer_can_restore_the_persisted_connection_intent() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        controller.toggle(true).await.unwrap();
        controller.suspend_for_update().await.unwrap();
        assert!(!controller.status().api_up);
        assert!(controller.snapshot().desktop.desired_enabled);
        assert!(controller.maintenance.load(Ordering::Relaxed));
        controller.resume_after_update_failure().await;
        assert!(controller.status().api_up);
        assert!(!controller.maintenance.load(Ordering::Relaxed));
        controller.toggle(false).await.unwrap();
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }
    #[tokio::test]
    async fn owned_listener_pause_and_restart_stay_isolated() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller.toggle(true).await.unwrap();
        let port = controller.status().api_port;
        assert!(port > 0);
        assert!(controller.status().api_up);
        assert!(probe_owned_api(port, &controller.api.token()).await);
        assert!(controller.status().url.is_none());
        controller.toggle(false).await.unwrap();
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
        );
        assert!(!profile.load_desktop().unwrap().desired_enabled);
        drop(controller);
        let reopened = ServiceController::open_inner(profile, Some(0));
        assert!(!reopened.snapshot().desktop.desired_enabled);
        assert!(!reopened.status().api_up);
        drop(reopened);
        std::fs::remove_dir_all(home).unwrap();
    }
    #[tokio::test]
    async fn saving_the_current_provider_does_not_restart_or_write_state() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        controller.toggle(true).await.unwrap();
        let port = controller.status().api_port;
        let status_before = controller.status().last_check;
        let logs_before = controller.logs.recent(None, 1000).last_seq;
        let state_before = std::fs::read(controller.profile.state_path()).unwrap();
        controller
            .set_provider(controller.snapshot().desktop.provider)
            .await
            .unwrap();
        assert_eq!(controller.status().api_port, port);
        assert_eq!(controller.status().last_check, status_before);
        assert_eq!(controller.logs.recent(None, 1000).last_seq, logs_before);
        assert_eq!(
            std::fs::read(controller.profile.state_path()).unwrap(),
            state_before
        );
        assert!(probe_owned_api(port, &controller.api.token()).await);
        controller.toggle(false).await.unwrap();
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }
    #[tokio::test]
    async fn unrelated_listener_is_never_reported_as_owned_api() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(port));
        assert!(controller.toggle(true).await.is_err());
        assert_eq!(controller.status().health, Health::Conflict);
        assert!(!controller.status().api_up);
        controller.toggle(false).await.unwrap();
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        );
        drop(controller);
        drop(listener);
        std::fs::remove_dir_all(home).unwrap();
    }
    #[tokio::test]
    async fn crashed_api_task_is_restarted_by_supervisor() {
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        controller.toggle(true).await.unwrap();
        {
            let mut runtime = controller.runtime.lock().await;
            runtime.api_task.as_ref().unwrap().abort();
            let _ = runtime.api_task.take().unwrap().await;
            controller.start_locked(&mut runtime).await.unwrap();
        }
        assert!(controller.status().api_up);
        controller.toggle(false).await.unwrap();
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn tightening_access_only_revokes_affected_jobs() {
        use crate::core::exec_policy::{ExecMode, ExecRequest};
        use crate::core::exec_runtime::ExecJobStatus;
        let profile = profile();
        let home = profile.home.clone();
        let controller = ServiceController::open_inner(profile, Some(0));
        let mut policy = AccessPolicy {
            mode: ScopeMode::Folders,
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            ..Default::default()
        };
        for alias in ["a", "b"] {
            let path = home.join("files").join(alias);
            std::fs::create_dir_all(&path).unwrap();
            policy.roots.insert(alias.into(), path);
        }
        controller.save_file_access(policy.clone()).await.unwrap();
        let issued = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap();
        let principal = controller.access.principal_by_id(&issued.token.id).unwrap();
        controller.set_exec_enabled(true).await.unwrap();
        let submit = |alias: &str| {
            controller
                .exec
                .submit(
                    &principal,
                    ExecRequest {
                        root: alias.into(),
                        mode: ExecMode::Cmd,
                        command: Some("ping -n 30 127.0.0.1".into()),
                        ..Default::default()
                    },
                    controller.access.legacy_requests.read().unwrap(),
                    "test",
                )
                .unwrap()
                .1
        };
        let pending = submit("a");
        let running = submit("a");
        let other = submit("b");
        let approval = pending.approval.unwrap().id;
        controller
            .resolve_exec_approval(
                &running.approval.unwrap().id,
                ApprovalDecision::AllowSession,
            )
            .unwrap();
        assert_eq!(controller.snapshot().exec_sessions.len(), 1);
        policy.search = GrantScope::Off;
        controller.save_file_access(policy.clone()).await.unwrap();
        assert_eq!(controller.snapshot().pending_approvals.len(), 2);
        policy.roots.remove("a");
        controller.save_file_access(policy).await.unwrap();
        assert!(
            !controller
                .resolve_exec_approval(&approval, ApprovalDecision::AllowOnce)
                .unwrap()
        );
        assert_eq!(
            controller
                .exec
                .get_job_for(&principal.token_id, &pending.job_id)
                .unwrap()
                .status,
            ExecJobStatus::Denied
        );
        assert_eq!(
            controller
                .exec
                .get_job_for(&principal.token_id, &running.job_id)
                .unwrap()
                .status,
            ExecJobStatus::Cancelled
        );
        assert_eq!(
            controller
                .exec
                .get_job_for(&principal.token_id, &other.job_id)
                .unwrap()
                .status,
            ExecJobStatus::AwaitingApproval
        );
        assert!(controller.snapshot().exec_sessions.is_empty());
        tokio::time::timeout(Duration::from_secs(10), async {
            while controller
                .exec
                .get_job_for(&principal.token_id, &running.job_id)
                .unwrap()
                .duration_ms
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        controller.shutdown().await;
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn agent_exec_enforces_toggle_approval_session_and_sandbox_boundary() {
        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let project = home.join("files/demo-project");
        let outside = home.join("outside-sibling");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        let agent_key = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap()
            .secret;
        let legacy_key = controller.api.token();
        let port = controller.toggle(true).await.unwrap().api_port;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        async fn wait_auto_exec_terminal(
            client: &reqwest::Client,
            origin: &str,
            agent_key: &str,
            resp: reqwest::Response,
        ) -> Value {
            let status = resp.status();
            assert!(
                status == 200 || status == 202,
                "expected 200 or 202 for auto-allowed exec, got {status}"
            );
            let mut body: Value = resp.json().await.unwrap();
            if status == 200 {
                return body;
            }
            assert_eq!(
                body["status"], "running",
                "auto-allowed exec should run without approval, got {body}"
            );
            let job_id = body["job_id"].as_str().unwrap().to_owned();
            for _ in 0..3 {
                body = client
                    .get(format!("{origin}/agent/v1/exec/{job_id}?wait_ms=10000"))
                    .bearer_auth(agent_key)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if body["status"] != "running" {
                    return body;
                }
            }
            body
        }

        // 1) 默认关闭：返回 403
        let disabled_resp = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "direct",
                "program": "where",
                "args": ["cmd.exe"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(disabled_resp.status(), 403);

        // 2) 开启总开关，但旧版 file token 依然 401
        controller.set_exec_enabled(true).await.unwrap();
        assert!(controller.snapshot().exec_enabled);
        let legacy_resp = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&legacy_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "direct",
                "program": "where",
                "args": ["cmd.exe"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(legacy_resp.status(), 401);

        // 3) Direct 常规只读工具：无感自动放行并短等待直返 200（CI 慢启动时允许 202 running 后长轮询收尾）
        let direct_resp = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "direct",
                "program": "where",
                "args": ["cmd.exe"],
                "wait_ms": 10000
            }))
            .send()
            .await
            .unwrap();
        let direct_body = wait_auto_exec_terminal(&client, &origin, &agent_key, direct_resp).await;
        assert_eq!(direct_body["status"], "completed");
        assert_eq!(direct_body["exit_code"], 0);
        assert_eq!(direct_body["sandboxed"], true);

        // 4) 首次在该项目使用 cmd：进入 202 awaiting_approval，并出现在 pending_approvals
        let first_cmd = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "cmd",
                "command": "echo inside-ok> inside.txt",
                "reason": "write test marker"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(first_cmd.status(), 202);
        let first_body: Value = first_cmd.json().await.unwrap();
        assert_eq!(first_body["status"], "awaiting_approval");
        let job_id = first_body["job_id"].as_str().unwrap().to_owned();
        let approvals = controller.snapshot().pending_approvals;
        assert_eq!(approvals.len(), 1);
        assert!(approvals[0].allow_session);

        // 5) 桌面端批准「本会话允许此项目」，等待作业完成
        assert!(
            controller
                .resolve_exec_approval(&approvals[0].id, ApprovalDecision::AllowSession)
                .unwrap()
        );
        assert!(controller.snapshot().pending_approvals.is_empty());
        assert_eq!(controller.snapshot().exec_sessions.len(), 1);
        let mut finished = Value::Null;
        for _ in 0..3 {
            let poll: Value = client
                .get(format!("{origin}/agent/v1/exec/{job_id}?wait_ms=10000"))
                .bearer_auth(&agent_key)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if poll["status"] != "running" {
                finished = poll;
                break;
            }
        }
        assert_eq!(finished["status"], "completed");
        assert_eq!(finished["exit_code"], 0);
        assert!(project.join("inside.txt").is_file());

        // 6) P3 新口径：会话放行按命令身份记录（shell 以整条命令文本为准），
        //    不同文本的第二次 cmd 不再命中第 5 步的放行，须重新确认；相同文本
        //    仍可无感放行。写工作区外的尝试仍被写受限沙箱拦截。
        let escaped_file = outside.join("nope.txt");
        let second_cmd = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "cmd",
                "command": format!("echo nope> \"{}\"", escaped_file.display()),
                "wait_ms": 10000
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(second_cmd.status(), 202);
        let second_pending: Value = second_cmd.json().await.unwrap();
        assert_eq!(second_pending["status"], "awaiting_approval");
        let second_approvals = controller.snapshot().pending_approvals;
        assert_eq!(second_approvals.len(), 1);
        assert!(second_approvals[0].allow_session);

        // 6b) 与第 4 步完全相同的命令文本：命中第 5 步的会话放行，无感完成
        let repeat_cmd = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "cmd",
                "command": "echo inside-ok> inside.txt",
                "reason": "write test marker",
                "wait_ms": 10000
            }))
            .send()
            .await
            .unwrap();
        let repeat_body = wait_auto_exec_terminal(&client, &origin, &agent_key, repeat_cmd).await;
        assert_eq!(repeat_body["status"], "completed");
        assert_eq!(repeat_body["exit_code"], 0);

        // 6c) 批准第 6 步的待确认：作业运行，写工作区外被沙箱拦截
        assert!(
            controller
                .resolve_exec_approval(&second_approvals[0].id, ApprovalDecision::AllowSession)
                .unwrap()
        );
        assert!(controller.snapshot().pending_approvals.is_empty());
        let second_job_id = second_pending["job_id"].as_str().unwrap().to_owned();
        let mut second_body = Value::Null;
        for _ in 0..3 {
            let poll: Value = client
                .get(format!(
                    "{origin}/agent/v1/exec/{second_job_id}?wait_ms=10000"
                ))
                .bearer_auth(&agent_key)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if poll["status"] != "running" {
                second_body = poll;
                break;
            }
        }
        assert_eq!(second_body["status"], "completed");
        assert_ne!(second_body["exit_code"], 0);
        assert!(!escaped_file.exists());

        // 7) 关闭命令执行总开关：立即熔断并清空会话授权
        controller.set_exec_enabled(false).await.unwrap();
        assert!(controller.snapshot().exec_sessions.is_empty());
        let after_off = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-project",
                "mode": "direct",
                "program": "where",
                "args": ["cmd.exe"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(after_off.status(), 403);

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn agent_exec_long_poll_wakes_on_approval_denial_and_grandchild_exit() {
        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let project = home.join("files/demo-longpoll");
        std::fs::create_dir_all(&project).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        let agent_key = controller
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap()
            .secret;
        controller.set_exec_enabled(true).await.unwrap();
        let port = controller.toggle(true).await.unwrap().api_port;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // 1) 提交需审批命令（含继承管道的后台孙进程，验证长轮询实时唤醒且不会因孙进程卡死在 running）
        let submit: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-longpoll",
                "mode": "cmd",
                "command": "start /b cmd /c \"ping -n 30 127.0.0.1 >nul\" & echo longpoll-ok"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(submit["status"], "awaiting_approval");
        let job_id = submit["job_id"].as_str().unwrap().to_owned();
        let approval_id = controller.snapshot().pending_approvals[0].id.clone();

        // 2) 短 wait_ms 未审批时应按时返回 awaiting_approval
        let t0 = std::time::Instant::now();
        let waiting: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_id}?wait_ms=150"))
            .bearer_auth(&agent_key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(waiting["status"], "awaiting_approval");
        assert!(t0.elapsed() >= Duration::from_millis(120));

        // 3) 发起长轮询（wait_ms=15000），150ms 后桌面端批准，应迅速一步返回 completed 且不被 30s 孙进程阻塞
        let approver = controller.clone();
        let aid = approval_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = approver.resolve_exec_approval(&aid, ApprovalDecision::AllowOnce);
        });
        let t1 = std::time::Instant::now();
        let done: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_id}?wait_ms=15000"))
            .bearer_auth(&agent_key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done["status"], "completed");
        assert_eq!(done["exit_code"], 0);
        assert!(
            done["stdout"]
                .as_str()
                .unwrap_or("")
                .contains("longpoll-ok")
        );
        assert!(
            t1.elapsed() < Duration::from_secs(15),
            "long poll or detached grandchild stalled: {:?}",
            t1.elapsed()
        );

        // 4) 再提交一条审批命令，长轮询期间点击拒绝，应毫秒级立刻返回 denied
        let submit2: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-longpoll",
                "mode": "cmd",
                "command": "echo should-deny"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(submit2["status"], "awaiting_approval");
        let job_id2 = submit2["job_id"].as_str().unwrap().to_owned();
        let approval_id2 = controller.snapshot().pending_approvals[0].id.clone();

        let denier = controller.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = denier.resolve_exec_approval(&approval_id2, ApprovalDecision::Deny);
        });
        let t2 = std::time::Instant::now();
        let denied: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_id2}?wait_ms=10000"))
            .bearer_auth(&agent_key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(denied["status"], "denied");
        assert!(
            t2.elapsed() < Duration::from_secs(5),
            "long poll did not wake promptly on denial: {:?}",
            t2.elapsed()
        );

        // 5) 并发长轮询（超过 control_jobs 4 槽位）不得阻塞其他接口，且令牌撤销后长轮询返回 401
        let submit3: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&agent_key)
            .json(&json!({
                "root": "work",
                "cwd": "demo-longpoll",
                "mode": "cmd",
                "command": "echo concurrent-and-revoke"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(submit3["status"], "awaiting_approval");
        let job_id3 = submit3["job_id"].as_str().unwrap().to_owned();

        let mut waiters = Vec::new();
        for _ in 0..5 {
            let c = client.clone();
            let url = format!("{origin}/agent/v1/exec/{job_id3}?wait_ms=10000");
            let key = agent_key.clone();
            waiters.push(tokio::spawn(async move {
                c.get(url).bearer_auth(&key).send().await.unwrap().status()
            }));
        }
        tokio::time::sleep(Duration::from_millis(120)).await;

        let roots_t0 = std::time::Instant::now();
        let roots_resp = client
            .get(format!("{origin}/agent/v1/roots"))
            .bearer_auth(&agent_key)
            .send()
            .await
            .unwrap();
        assert_eq!(roots_resp.status(), 200);
        assert!(
            roots_t0.elapsed() < Duration::from_secs(5),
            "long polling blocked /agent/v1/roots: {:?}",
            roots_t0.elapsed()
        );

        // 撤销 Muse 专用令牌：会清空待审批并唤醒长轮询，唤醒后凭证复核返回 401
        controller.set_agent_access(false).await.unwrap();
        for waiter in waiters {
            let code = tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("waiter should wake after token revoke")
                .unwrap();
            assert_eq!(code, 401);
        }

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn fresh_folders_setup_survives_restart_without_legacy_files_and_opts_in_cleanly() {
        let mut folders_profile = profile();
        folders_profile.onboarding_qa = true;
        let home = folders_profile.home.clone();
        let controller = ServiceController::open_inner(folders_profile.clone(), Some(0));
        assert!(!folders_profile.state_path().exists());
        assert!(!controller.snapshot().legacy_api_enabled);
        assert!(controller.rotate_file_token().await.is_err());

        // 1) 新用户选择「指定文件夹模式」：不应提前生成 config.json 或旧版 token。
        let folders = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: [("qa".into(), home.join("files"))].into(),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            ..AccessPolicy::default()
        };
        controller.save_file_access(folders).await.unwrap();
        assert!(!folders_profile.config_path().exists());
        assert!(!folders_profile.token_path().exists());
        assert!(controller.snapshot().setup_error.is_none());
        assert!(!controller.snapshot().connection_configured);
        controller.shutdown().await;
        drop(controller);

        // 2) 重启后不应报 token 缺失错误，且可正常生成 Muse 专用令牌并启动服务。
        let reopened = ServiceController::open_inner(folders_profile.clone(), Some(0));
        let snap = reopened.snapshot();
        assert!(snap.setup_error.is_none());
        assert!(!snap.fresh_setup && !snap.legacy_api_enabled && snap.legacy_api_can_enable);
        let agent_key = reopened
            .create_agent_token(AgentTokenDraft::default())
            .await
            .unwrap()
            .secret;
        let started = reopened.toggle(true).await.unwrap();
        assert!(started.api_up);

        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let origin = format!("http://127.0.0.1:{}", started.api_port);
        assert_eq!(
            client
                .get(format!("{origin}/agent/v1/roots"))
                .bearer_auth(&agent_key)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{origin}/api/health"))
                .bearer_auth(&reopened.api.token())
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // 3) 运行中显式开启旧版 /api：自动从指定文件夹初始化 config.json 与 token，并立即生效。
        reopened.set_legacy_api_enabled(true).await.unwrap();
        assert!(folders_profile.config_path().exists() && folders_profile.token_path().exists());
        let legacy_key = token::load(&folders_profile.token_path()).unwrap();
        assert_eq!(
            client
                .get(format!("{origin}/api/health"))
                .bearer_auth(&legacy_key)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 4) 轮换旧版令牌：旧令牌失效、新令牌生效；随后撤销 Agent 令牌时服务仍靠旧版表面维持。
        reopened.rotate_file_token().await.unwrap();
        let rotated_key = token::load(&folders_profile.token_path()).unwrap();
        assert_ne!(rotated_key, legacy_key);
        assert_eq!(
            client
                .get(format!("{origin}/api/health"))
                .bearer_auth(&legacy_key)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            client
                .get(format!("{origin}/api/health"))
                .bearer_auth(&rotated_key)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 5) 撤销 Agent 后再关闭旧版 /api：因双表面均关闭，连接自动暂停。
        reopened.set_agent_access(false).await.unwrap();
        assert!(reopened.status().api_up);
        reopened.set_legacy_api_enabled(false).await.unwrap();
        assert!(!reopened.snapshot().legacy_api_enabled);
        assert!(!reopened.status().api_up);
        assert!(!reopened.desktop_state().desired_enabled);
        assert!(folders_profile.token_path().exists());
        reopened.shutdown().await;
        drop(reopened);

        // 6) 纯整机模式（无 config.json）禁止开启旧版 /api。
        let mut full_profile = profile();
        full_profile.onboarding_qa = true;
        let full_home = full_profile.home.clone();
        let full_ctrl = ServiceController::open_inner(full_profile, Some(0));
        full_ctrl
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Full,
                search: GrantScope::AllLocal,
                read: GrantScope::AllLocal,
                write: GrantScope::AllLocal,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        assert!(!full_ctrl.snapshot().legacy_api_can_enable);
        assert!(full_ctrl.set_legacy_api_enabled(true).await.is_err());
        full_ctrl.shutdown().await;
        drop(full_ctrl);

        std::fs::remove_dir_all(home).unwrap();
        std::fs::remove_dir_all(full_home).unwrap();
    }

    #[tokio::test]
    async fn legacy_opt_in_migration_keeps_pure_legacy_users_on_and_tightens_v03_agent_users() {
        // 1) 纯旧版存量用户：存在 config.json + token、无 agent-token、desktop-state 未含该字段 -> 自动开启且不提前写盘。
        let legacy_profile = profile();
        let legacy_home = legacy_profile.home.clone();
        legacy_profile.initialize_development().unwrap();
        let legacy_ctrl = ServiceController::open_inner(legacy_profile.clone(), Some(0));
        assert!(legacy_ctrl.snapshot().legacy_api_enabled);
        assert!(legacy_ctrl.snapshot().connection_configured);
        assert!(!legacy_profile.state_path().exists());
        // 显式关闭后重启保持关闭，不再被自动开启。
        legacy_ctrl.set_legacy_api_enabled(false).await.unwrap();
        legacy_ctrl.shutdown().await;
        drop(legacy_ctrl);
        let legacy_reopened = ServiceController::open_inner(legacy_profile.clone(), Some(0));
        assert!(!legacy_reopened.snapshot().legacy_api_enabled);
        assert!(!legacy_reopened.snapshot().connection_configured);
        legacy_reopened.shutdown().await;
        drop(legacy_reopened);

        // 2) v0.3.x 文件夹模式 Agent 用户：有 config.json + token + agent-token，desktop-state 未含该字段 -> 自动收紧关闭。
        let agent_profile = profile();
        let agent_home = agent_profile.home.clone();
        agent_profile.initialize_development().unwrap();
        let bootstrap = ServiceController::open_inner(agent_profile.clone(), Some(0));
        bootstrap
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("development".into(), agent_home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        bootstrap.set_agent_access(true).await.unwrap();
        bootstrap.shutdown().await;
        drop(bootstrap);
        // 模拟从旧版本升级：desktop-state.json 存在但尚未记录 legacy_api_enabled 字段。
        std::fs::write(agent_profile.state_path(), r#"{"desired_enabled":false}"#).unwrap();
        let upgraded = ServiceController::open_inner(agent_profile.clone(), Some(0));
        assert!(!upgraded.snapshot().legacy_api_enabled);
        assert!(upgraded.snapshot().legacy_api_can_enable);
        assert!(upgraded.snapshot().connection_configured);
        let started = upgraded.toggle(true).await.unwrap();
        assert!(started.api_up);

        // 撤销 Agent 令牌后自动暂停，且重启时不会把残留的旧 token 误判回开启状态。
        upgraded.set_agent_access(false).await.unwrap();
        assert!(!upgraded.status().api_up);
        assert!(!upgraded.snapshot().connection_configured);
        upgraded.shutdown().await;
        drop(upgraded);

        let after_revoke = ServiceController::open_inner(agent_profile.clone(), Some(0));
        assert!(!after_revoke.snapshot().legacy_api_enabled);
        assert!(!after_revoke.snapshot().connection_configured);
        assert!(after_revoke.snapshot().setup_error.is_none());
        after_revoke.shutdown().await;
        drop(after_revoke);

        std::fs::remove_dir_all(legacy_home).unwrap();
        std::fs::remove_dir_all(agent_home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn multi_token_exec_isolates_jobs_sessions_and_single_token_revocation() {
        use crate::core::agent_tokens::AgentTokenScopes;

        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let project = home.join("files/team-proj");
        std::fs::create_dir_all(&project).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        controller.set_exec_enabled(true).await.unwrap();

        let tok_a = controller
            .create_agent_token(AgentTokenDraft {
                note: "backend".into(),
                scopes: AgentTokenScopes::default(),
                roots: None,
            })
            .await
            .unwrap();
        let tok_b = controller
            .create_agent_token(AgentTokenDraft {
                note: "frontend".into(),
                scopes: AgentTokenScopes::default(),
                roots: None,
            })
            .await
            .unwrap();
        let tok_no_exec = controller
            .create_agent_token(AgentTokenDraft {
                note: "reviewer".into(),
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: true,
                    exec: false,
                },
                roots: None,
            })
            .await
            .unwrap();

        let port = controller.toggle(true).await.unwrap().api_port;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // Sync Muse name for Token A
        assert_eq!(
            client
                .post(format!("{origin}/agent/v1/client/identity"))
                .bearer_auth(&tok_a.secret)
                .json(&json!({"name": "BackendMuse"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 1) Token with exec=false is rejected 403
        assert_eq!(
            client
                .post(format!("{origin}/agent/v1/exec"))
                .bearer_auth(&tok_no_exec.secret)
                .json(&json!({
                    "root": "work",
                    "cwd": "team-proj",
                    "mode": "cmd",
                    "command": "echo hi",
                }))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );

        // 2) Token A submits Session-tier command -> 202 awaiting_approval with requester identity
        let sub_a: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok_a.secret)
            .json(&json!({
                "root": "work",
                "cwd": "team-proj",
                "mode": "cmd",
                "command": "echo from-a",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let job_a = sub_a["job_id"].as_str().unwrap().to_owned();
        let approvals = controller.snapshot().pending_approvals;
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].token_id, tok_a.token.id);
        assert_eq!(approvals[0].muse_name.as_deref(), Some("BackendMuse"));
        assert_eq!(approvals[0].token_note, "backend");

        // 3) Token B cannot read or cancel Token A's job (404)
        assert_eq!(
            client
                .get(format!("{origin}/agent/v1/exec/{job_a}"))
                .bearer_auth(&tok_b.secret)
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            client
                .post(format!("{origin}/agent/v1/exec/{job_a}/cancel"))
                .bearer_auth(&tok_b.secret)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );

        // 4) Approve Token A with AllowSession -> Token B still requires approval in same workspace
        controller
            .resolve_exec_approval(&approvals[0].id, ApprovalDecision::AllowSession)
            .unwrap();
        let sub_b: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok_b.secret)
            .json(&json!({
                "root": "work",
                "cwd": "team-proj",
                "mode": "cmd",
                "command": "echo from-b",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sub_b["status"], "awaiting_approval");
        let job_b = sub_b["job_id"].as_str().unwrap().to_owned();

        // 5) Revoking Token A only clears Token A's session & does NOT affect Token B's pending approval
        controller
            .revoke_agent_token(&tok_a.token.id)
            .await
            .unwrap();
        assert!(controller.snapshot().exec_sessions.is_empty());
        assert_eq!(controller.snapshot().pending_approvals.len(), 1);
        assert_eq!(
            controller.snapshot().pending_approvals[0].token_id,
            tok_b.token.id
        );
        let status_b: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_b}"))
            .bearer_auth(&tok_b.secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_b["status"], "awaiting_approval");

        // Wait for Token A's cancelled worker thread & child process to release Windows handles before removing `home`.
        tokio::time::timeout(Duration::from_secs(10), async {
            while controller
                .exec
                .get_job_for(&tok_a.token.id, &job_a)
                .is_some_and(|job| job.duration_ms.is_none())
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn remote_approval_isolation_pairing_csrf_pin_and_routing_work_end_to_end() {
        use crate::core::agent_tokens::{AgentTokenDraft, AgentTokenScopes};
        use crate::core::remote_approval::RemoteApprovalMode;
        use reqwest::header::{COOKIE, HeaderValue};

        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let proj = home.join("files/diag-proj");
        std::fs::create_dir_all(&proj).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        controller.set_exec_enabled(true).await.unwrap();
        let tok = controller
            .create_agent_token(AgentTokenDraft {
                note: "remote-helper".into(),
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: true,
                    exec: true,
                },
                roots: None,
            })
            .await
            .unwrap();

        let port = controller.toggle(true).await.unwrap().api_port;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // 1) Disabled by default -> /approval and /approval/api/state return 404
        assert_eq!(
            client
                .get(format!("{origin}/approval"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            client
                .get(format!("{origin}/approval/api/state"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert!(controller.should_popup_local_desktop());

        // 2) Enable remote approval in RemotePreferred mode
        controller
            .set_remote_approval_config(true, RemoteApprovalMode::RemotePreferred)
            .await
            .unwrap();
        // Agent token MUST be rejected on /approval/*
        assert_eq!(
            client
                .get(format!("{origin}/approval/api/state"))
                .bearer_auth(&tok.secret)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // Unauthenticated HTML page serves with strict CSP & no-store
        let html_resp = client
            .get(format!("{origin}/approval"))
            .send()
            .await
            .unwrap();
        assert_eq!(html_resp.status(), 200);
        assert_eq!(
            html_resp
                .headers()
                .get("x-frame-options")
                .and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        assert!(html_resp.headers().get("content-security-policy").is_some());

        // 3) Pair with 3-min one-time code
        let issued = controller.create_remote_pairing_code("Mac Safari").unwrap();
        let pair_resp = client
            .post(format!("{origin}/approval/api/pair"))
            .json(&json!({"code": issued.code, "label": "My Mac"}))
            .send()
            .await
            .unwrap();
        assert_eq!(pair_resp.status(), 200);
        let set_cookie = pair_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
        let raw_sid = cookie_pair.strip_prefix("ml_approval_sid=").unwrap();
        assert!(raw_sid.starts_with("mas_"));
        let pair_json: Value = pair_resp.json().await.unwrap();
        assert_eq!(pair_json["authenticated"], true);
        let csrf = pair_json["csrf_token"].as_str().unwrap().to_owned();

        // Reusing the one-time pairing code fails with 401
        assert_eq!(
            client
                .post(format!("{origin}/approval/api/pair"))
                .json(&json!({"code": issued.code}))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // Approval session secret MUST NOT work on /agent/v1/*
        assert_eq!(
            client
                .get(format!("{origin}/agent/v1/roots"))
                .bearer_auth(raw_sid)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 4) Start active long-poll -> RemotePreferred suppresses local popup
        let seq = pair_json["seq"].as_u64().unwrap_or(0);
        let poll_client = client.clone();
        let poll_url = format!("{origin}/approval/api/poll?since={seq}&wait_ms=10000");
        let poll_cookie = cookie_pair.clone();
        let poll_task = tokio::spawn(async move {
            poll_client
                .get(poll_url)
                .header(COOKIE, HeaderValue::from_str(&poll_cookie).unwrap())
                .send()
                .await
                .unwrap()
        });
        for _ in 0..30 {
            if !controller.should_popup_local_desktop() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !controller.should_popup_local_desktop(),
            "active remote approval client should suppress local focus-stealing popup"
        );

        // 5) Submit Session command -> wakes remote long-poll -> CSRF enforced -> remote AllowOnce succeeds
        let sub: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "diag-proj",
                "mode": "cmd",
                "command": "echo remote-ok",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sub["status"], "awaiting_approval");
        let job_id = sub["job_id"].as_str().unwrap().to_owned();

        let poll_resp = poll_task.await.unwrap();
        assert_eq!(poll_resp.status(), 200);
        let poll_body: Value = poll_resp.json().await.unwrap();
        let approval_id = poll_body["pending_approvals"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Missing CSRF header -> 403
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/approvals/{approval_id}/decide"
                ))
                .header(COOKIE, &cookie_pair)
                .json(&json!({"decision": "allow_once"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // Cross-site header -> 403
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/approvals/{approval_id}/decide"
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .header("sec-fetch-site", "cross-site")
                .json(&json!({"decision": "allow_once"}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // Valid CSRF + cookie -> 200
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/approvals/{approval_id}/decide"
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .json(&json!({"decision": "allow_once"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        // Agent exec long-poll observes completion
        let done: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_id}?wait_ms=10000"))
            .bearer_auth(&tok.secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(done["status"], "completed");
        assert!(done["stdout"].as_str().unwrap().contains("remote-ok"));

        // 6) PIN enforcement on Always / unsandboxed remote approval; Deny never requires PIN
        controller.set_remote_approval_pin("246810").unwrap();
        let high_sub: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "diag-proj",
                "mode": "cmd",
                "command": "echo unsandboxed-check",
                "unsandboxed": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(high_sub["status"], "awaiting_approval");
        let high_approval_id = controller.snapshot().pending_approvals[0].id.clone();

        // Approving without PIN -> 403 pin_required
        let no_pin = client
            .post(format!(
                "{origin}/approval/api/approvals/{high_approval_id}/decide"
            ))
            .header(COOKIE, &cookie_pair)
            .header("x-muselink-csrf", &csrf)
            .json(&json!({"decision": "allow_once"}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_pin.status(), 403);
        let no_pin_body: Value = no_pin.json().await.unwrap();
        assert_eq!(no_pin_body["error"], "pin_required");

        // Wrong PIN -> 403 pin_invalid
        let bad_pin = client
            .post(format!(
                "{origin}/approval/api/approvals/{high_approval_id}/decide"
            ))
            .header(COOKIE, &cookie_pair)
            .header("x-muselink-csrf", &csrf)
            .json(&json!({"decision": "allow_once", "pin": "000000"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_pin.status(), 403);
        let bad_pin_body: Value = bad_pin.json().await.unwrap();
        assert_eq!(bad_pin_body["error"], "pin_invalid");

        // Deny without PIN -> 200 immediately
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/approvals/{high_approval_id}/decide"
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .json(&json!({"decision": "deny"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // 7) L1 remote emergency disable disables the Muse token immediately
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/tokens/{}/disable",
                    tok.token.id
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("{origin}/agent/v1/roots"))
                .bearer_auth(&tok.secret)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn timed_auto_approve_tiers_hard_floor_and_memory_only() {
        use crate::core::agent_tokens::{AgentTokenDraft, AgentTokenScopes};
        use crate::core::exec_runtime::TimedGrantTier;

        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let proj = home.join("files/ops-proj");
        std::fs::create_dir_all(&proj).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        controller.set_exec_enabled(true).await.unwrap();
        let tok = controller
            .create_agent_token(AgentTokenDraft {
                note: "ops-muse".into(),
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: true,
                    exec: true,
                },
                roots: None,
            })
            .await
            .unwrap();

        let port = controller.toggle(true).await.unwrap().api_port;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // Reject duration > 24h
        assert!(
            controller
                .grant_timed_auto_approve(&tok.token.id, TimedGrantTier::Full, 24 * 3600 + 1)
                .is_err()
        );

        // 1) Tier 2 (Sandbox): auto-approves sandboxed Session cmd, still prompts on unsandboxed
        controller
            .grant_timed_auto_approve(&tok.token.id, TimedGrantTier::Sandbox, 900)
            .unwrap();
        let s_res: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "ops-proj",
                "mode": "cmd",
                "command": "echo tier2-ok",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(s_res["status"], "awaiting_approval");

        let unsand_res: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "ops-proj",
                "mode": "cmd",
                "command": "echo need-prompt",
                "unsandboxed": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsand_res["status"], "awaiting_approval");
        let pending_id = controller.snapshot().pending_approvals[0].id.clone();
        controller
            .resolve_exec_approval(&pending_id, ApprovalDecision::Deny)
            .unwrap();

        // Tier 2 (Sandbox) still requires manual approval for obfuscated_command.
        // Use a benign `cmd` echo containing `-enc` instead of spawning real `powershell -enc`,
        // so Windows AV/HIPS (e.g. Huorong) never flags `cargo test` as suspicious PowerShell.
        let obf_tier2: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "ops-proj",
                "mode": "cmd",
                "command": "echo -enc benign-fixture",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(obf_tier2["status"], "awaiting_approval");
        let pending_obf = controller.snapshot().pending_approvals[0].clone();
        assert!(pending_obf.risk_tags.contains(&"obfuscated_command"));
        controller
            .resolve_exec_approval(&pending_obf.id, ApprovalDecision::Deny)
            .unwrap();

        // 2) Tier 3 (Full): auto-approves unsandboxed & high-risk commands without prompting
        controller
            .grant_timed_auto_approve(&tok.token.id, TimedGrantTier::Full, 900)
            .unwrap();
        let full_res: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "ops-proj",
                "mode": "cmd",
                "command": "echo tier3-ok",
                "unsandboxed": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(full_res["status"], "awaiting_approval");

        let obf_res: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok.secret)
            .json(&json!({
                "root": "work",
                "cwd": "ops-proj",
                "mode": "cmd",
                "command": "echo -enc benign-fixture",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(obf_res["status"], "awaiting_approval");

        // Wait for spawned cmd jobs to release Windows directory handles before cleanup.
        let launched_jobs = [
            s_res["job_id"].as_str().unwrap().to_owned(),
            full_res["job_id"].as_str().unwrap().to_owned(),
            obf_res["job_id"].as_str().unwrap().to_owned(),
        ];
        tokio::time::timeout(Duration::from_secs(15), async {
            while launched_jobs.iter().any(|job_id| {
                controller
                    .exec
                    .get_job_for(&tok.token.id, job_id)
                    .is_some_and(|job| job.duration_ms.is_none())
            }) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // 3) Pause / restart clears all timed grants (memory-only)
        controller.shutdown().await;
        drop(controller);

        let reopened = ServiceController::open_inner(profile.clone(), Some(0));
        assert!(reopened.snapshot().timed_grants.is_empty());
        reopened.shutdown().await;
        drop(reopened);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn remote_approval_v051_hardening_r7_r8_audit_and_env_scrub() {
        use crate::core::agent_tokens::{AgentTokenDraft, AgentTokenScopes};
        use crate::core::remote_approval::RemoteApprovalMode;
        use reqwest::header::COOKIE;

        let profile = profile();
        let home = profile.home.clone();
        profile.initialize_development().unwrap();
        let proj = home.join("files/hardening-proj");
        std::fs::create_dir_all(&proj).unwrap();

        let controller = ServiceController::open_inner(profile.clone(), Some(0));
        controller
            .save_file_access(AccessPolicy {
                mode: ScopeMode::Folders,
                roots: [("work".into(), home.join("files"))].into(),
                search: GrantScope::Folders,
                read: GrantScope::Folders,
                write: GrantScope::Folders,
                ..AccessPolicy::default()
            })
            .await
            .unwrap();
        controller.set_exec_enabled(true).await.unwrap();
        controller
            .set_remote_approval_config(true, RemoteApprovalMode::RemoteOnly)
            .await
            .unwrap();

        let tok_a = controller
            .create_agent_token(AgentTokenDraft {
                note: "token-alpha".into(),
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: true,
                    exec: true,
                },
                roots: None,
            })
            .await
            .unwrap();
        let tok_b = controller
            .create_agent_token(AgentTokenDraft {
                note: "token-beta".into(),
                scopes: AgentTokenScopes {
                    search: true,
                    read: true,
                    write: true,
                    exec: true,
                },
                roots: None,
            })
            .await
            .unwrap();

        let port = controller.toggle(true).await.unwrap().api_port;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let origin = format!("http://127.0.0.1:{port}");

        // #1: Unauthenticated /approval/api/state returns ONLY {"authenticated": false}
        let unauth_state: Value = client
            .get(format!("{origin}/approval/api/state"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unauth_state, json!({"authenticated": false}));

        // #6 (R7): RemoteOnly with no active remote client never pops up local desktop
        assert!(!controller.should_popup_local_desktop());

        // #3: Pairing lockout returns 429 with retry_after_sec > 0
        let _ = controller.create_remote_pairing_code("Lock Test").unwrap();
        for _ in 0..4 {
            assert_eq!(
                client
                    .post(format!("{origin}/approval/api/pair"))
                    .json(&json!({"code": "XXXX-YYYY-ZZZZ"}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
        }
        let locked_resp = client
            .post(format!("{origin}/approval/api/pair"))
            .json(&json!({"code": "XXXX-YYYY-ZZZZ"}))
            .send()
            .await
            .unwrap();
        assert_eq!(locked_resp.status(), 429);
        let locked_body: Value = locked_resp.json().await.unwrap();
        assert_eq!(locked_body["error"], "pairing_locked");
        assert!(locked_body["retry_after_sec"].as_u64().unwrap_or(0) > 0);

        // Fresh pairing code resets lockout and pairs cleanly
        let issued = controller.create_remote_pairing_code("QA Browser").unwrap();
        let pair_resp = client
            .post(format!("{origin}/approval/api/pair"))
            .json(&json!({"code": issued.code, "label": "QA-Edge"}))
            .send()
            .await
            .unwrap();
        assert_eq!(pair_resp.status(), 200);
        let cookie_pair = pair_resp
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let pair_json: Value = pair_resp.json().await.unwrap();
        let csrf = pair_json["csrf_token"].as_str().unwrap().to_owned();

        // #10: Invalid decision returns 400 invalid_decision with allowed values
        let bad_dec = client
            .post(format!("{origin}/approval/api/approvals/apr_fake/decide"))
            .header(COOKIE, &cookie_pair)
            .header("x-muselink-csrf", &csrf)
            .json(&json!({"decision": "allow_forever"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_dec.status(), 400);
        let bad_dec_body: Value = bad_dec.json().await.unwrap();
        assert_eq!(bad_dec_body["error"], "invalid_decision");
        assert_eq!(
            bad_dec_body["allowed"],
            json!(["deny", "allow_once", "allow_session"])
        );

        // #4: Unknown approval decide returns 404 and writes an audit record
        let miss_dec = client
            .post(format!(
                "{origin}/approval/api/approvals/apr_nonexistent/decide"
            ))
            .header(COOKIE, &cookie_pair)
            .header("x-muselink-csrf", &csrf)
            .json(&json!({"decision": "allow_once"}))
            .send()
            .await
            .unwrap();
        assert_eq!(miss_dec.status(), 404);
        let audit_raw = std::fs::read_to_string(home.join("audit.log")).unwrap();
        assert!(
            audit_raw.contains("rejected:apr_nonexistent") && audit_raw.contains("\"code\":404"),
            "rejected decide attempt should be audited"
        );

        // #5 (R8) + #14 (env scrub on remote approval):
        // Submit concurrent pending approvals for token A and token B.
        let sub_a: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok_a.secret)
            .json(&json!({
                "root": "work",
                "cwd": "hardening-proj",
                "mode": "cmd",
                "command": "echo token-a-cmd",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sub_a["status"], "awaiting_approval");
        let job_a = sub_a["job_id"].as_str().unwrap().to_owned();

        // Inject a sensitive env var into our own process temporarily to verify remote-approved child scrubs it
        // SAFETY: test-scoped unique key checked only by this spawned child.
        unsafe {
            std::env::set_var("MUSE_R14_TEST_API_KEY", "sk-secret-do-not-leak");
        }
        let sub_b: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok_b.secret)
            .json(&json!({
                "root": "work",
                "cwd": "hardening-proj",
                "mode": "cmd",
                "command": "echo KEY=[%MUSE_R14_TEST_API_KEY%]",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sub_b["status"], "awaiting_approval");
        let job_b = sub_b["job_id"].as_str().unwrap().to_owned();
        let approval_b = sub_b["approval"]["id"].as_str().unwrap().to_owned();

        // Emergency-disable token A via remote approval API
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/tokens/{}/disable",
                    tok_a.token.id
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // Token A's pending approval must vanish immediately; Token B's remains intact
        let pending = controller.snapshot().pending_approvals;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, approval_b);
        assert_eq!(pending[0].token_id, tok_b.token.id);
        let job_a_state = controller
            .exec
            .get_job_for(&tok_a.token.id, &job_a)
            .unwrap();
        assert_eq!(
            job_a_state.status,
            crate::core::exec_runtime::ExecJobStatus::Denied
        );

        // A7: In RemoteOnly mode, local desktop allow decisions must be blocked while pending stays intact
        assert!(
            controller
                .resolve_exec_approval(&approval_b, ApprovalDecision::AllowOnce)
                .is_err()
        );
        assert!(
            controller
                .resolve_exec_approval(&approval_b, ApprovalDecision::AllowSession)
                .is_err()
        );
        assert_eq!(controller.snapshot().pending_approvals.len(), 1);

        // Approve token B remotely and verify sensitive env var was scrubbed (#14)
        assert_eq!(
            client
                .post(format!(
                    "{origin}/approval/api/approvals/{approval_b}/decide"
                ))
                .header(COOKIE, &cookie_pair)
                .header("x-muselink-csrf", &csrf)
                .json(&json!({"decision": "allow_once"}))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let done_b: Value = client
            .get(format!("{origin}/agent/v1/exec/{job_b}?wait_ms=10000"))
            .bearer_auth(&tok_b.secret)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        unsafe {
            std::env::remove_var("MUSE_R14_TEST_API_KEY");
        }
        assert_eq!(done_b["status"], "completed");
        let stdout_b = done_b["stdout"].as_str().unwrap_or("");
        assert!(
            !stdout_b.contains("sk-secret-do-not-leak"),
            "remote-approved command must scrub sensitive env vars, got: {stdout_b}"
        );

        // A7: Local desktop Deny remains permitted in RemoteOnly mode as an emergency stop
        let sub_deny: Value = client
            .post(format!("{origin}/agent/v1/exec"))
            .bearer_auth(&tok_b.secret)
            .json(&json!({
                "root": "work",
                "cwd": "hardening-proj",
                "mode": "cmd",
                "command": "echo local-deny-ok",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sub_deny["status"], "awaiting_approval");
        let deny_approval_id = sub_deny["approval"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            controller
                .resolve_exec_approval(&deny_approval_id, ApprovalDecision::Deny)
                .unwrap(),
            true
        );

        // #6 (R7): Turning remote approval off returns 404 on /approval/* and restores local popup
        controller
            .set_remote_approval_config(false, RemoteApprovalMode::RemoteOnly)
            .await
            .unwrap();
        assert_eq!(
            client
                .get(format!("{origin}/approval"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert_eq!(
            client
                .get(format!("{origin}/approval/api/state"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        assert!(controller.should_popup_local_desktop());

        controller.shutdown().await;
        drop(controller);
        std::fs::remove_dir_all(home).unwrap();
    }
}
