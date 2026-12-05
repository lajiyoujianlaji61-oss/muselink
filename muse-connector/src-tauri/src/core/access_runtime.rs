use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use super::access::{
    AccessPolicy, ERR_NOT_AUTHORIZED, GrantScope, Operation, ScopeMode, fixed_local_roots,
    protected_path, reject_reparse_ancestors,
};
use super::agent_tokens::{
    self, AGENT_TOKENS_FILE, AgentPrincipal, AgentTokenDraft, AgentTokenRecord, AgentTokenUpdate,
    AgentTokenView, ClientIdentityResult, IdentityRateLimiter, IdentityUpdateError,
    IssuedAgentToken, LEGACY_AGENT_TOKEN_FILE, LoadedAgentToken, MAX_AGENT_TOKENS,
};
use super::audit::now_iso;
use super::config::BridgeConfig;
use super::search::{SearchError, SearchIndex, SearchRequest, SearchResponse};
use super::token;
use crate::profile::RuntimeProfile;

const VERSION: u32 = 1;
const INDEX_MARKER: &str = "search-index-state";
const LAST_USED_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const HEALTH_PROBE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum IndexPhase {
    Waiting,
    Indexing,
    Ready,
    DirectorySearch,
    Unavailable,
    Clearing,
    Cleared,
    ClearFailed,
}

impl IndexPhase {
    fn suspended(self) -> bool {
        matches!(self, Self::Clearing | Self::Cleared | Self::ClearFailed)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct IndexStatus {
    state: IndexPhase,
    bytes: Option<u64>,
}

#[derive(Default)]
struct IndexLifecycle {
    prewarm_cancel: Arc<AtomicBool>,
    stopped: bool,
}

#[derive(Serialize, Deserialize)]
struct AccessSettings {
    version: u32,
    policy: AccessPolicy,
    #[serde(default)]
    preserve_legacy_read_only: bool,
}

struct ActiveAccess {
    policy: Option<AccessPolicy>,
    preserve_legacy_read_only: bool,
    tokens: Vec<LoadedAgentToken>,
    tokens_version: u64,
    blocked: bool,
    cancel: Arc<AtomicBool>,
}

pub(crate) struct HealthProbeGuard {
    access: Arc<AccessRuntime>,
    digest: [u8; 32],
}

impl Drop for HealthProbeGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.access.health_probe.lock()
            && guard.as_ref().is_some_and(|(d, _)| *d == self.digest)
        {
            *guard = None;
        }
    }
}

#[derive(Debug)]
pub(crate) enum AgentSearchError {
    Unauthorized,
    Forbidden,
    Search(SearchError),
    WorkerFailed,
}

#[derive(Serialize)]
pub(crate) struct AgentDesktopLocation {
    pub root: String,
    pub path: String,
    pub absolute_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizedFolderNode {
    pub name: String,
    pub alias: String,
    pub relative: String,
    pub scope: String,
    pub path: String,
    pub has_children: bool,
}

pub(crate) struct AccessRuntime {
    settings_path: PathBuf,
    agent_tokens_path: PathBuf,
    protected: Vec<PathBuf>,
    write_protected: Vec<PathBuf>,
    search_excluded: Vec<PathBuf>,
    development_home: Option<PathBuf>,
    active: RwLock<ActiveAccess>,
    last_used_flush: Mutex<Option<Instant>>,
    health_probe: Mutex<Option<([u8; 32], Instant)>>,
    identity_rate: Mutex<IdentityRateLimiter>,
    migrated_legacy_secret: Mutex<Option<String>>,
    pending_secrets: Mutex<HashMap<String, String>>,
    index: Arc<SearchIndex>,
    scoped_indexes: Mutex<VecDeque<(PathBuf, Arc<SearchIndex>)>>,
    scoped_cache: PathBuf,
    index_home: PathBuf,
    index_phase: RwLock<IndexPhase>,
    index_lifecycle: Arc<Mutex<IndexLifecycle>>,
    #[cfg(windows)]
    everything: Option<super::everything::Everything>,
    #[cfg(target_os = "macos")]
    spotlight: Option<super::spotlight::Spotlight>,
    search_slot: Arc<Semaphore>,
    pub(crate) legacy_requests: RwLock<()>,
}

impl AccessRuntime {
    pub(crate) fn index_home(&self) -> &Path {
        &self.index_home
    }

    #[cfg(all(test, windows))]
    pub(super) fn with_test_engine(
        profile: &RuntimeProfile,
        engine: super::everything::Everything,
    ) -> Arc<Self> {
        let (mut access, error) = Self::open(profile);
        assert!(error.is_none());
        Arc::get_mut(&mut access).unwrap().everything = Some(engine);
        access
    }

    pub(crate) fn open(profile: &RuntimeProfile) -> (Arc<Self>, Option<String>) {
        let settings_path = profile.home.join("file-access.json");
        let cache_path = profile.home.join("file-name-index.json");
        let agent_tokens_path = profile.home.join(AGENT_TOKENS_FILE);
        let legacy_agent_token_path = profile.home.join(LEGACY_AGENT_TOKEN_FILE);
        let (tokens, migrated_legacy_secret, credential_error) =
            match agent_tokens::load_store(&agent_tokens_path) {
                Ok(loaded) => (loaded, None, None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match agent_tokens::load_legacy_token(&legacy_agent_token_path) {
                        Ok(legacy_secret) => {
                            let migrated = agent_tokens::migrate_legacy_record(&legacy_secret);
                            let list = vec![migrated];
                            match agent_tokens::save_store(&agent_tokens_path, &list) {
                                Ok(()) => {
                                    let _ = std::fs::remove_file(&legacy_agent_token_path);
                                    (list, Some(legacy_secret), None)
                                }
                                Err(_) => (
                                    Vec::new(),
                                    None,
                                    Some(
                                        "无法迁移旧版 Agent 令牌，请检查凭证文件和目录权限"
                                            .to_string(),
                                    ),
                                ),
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), None, None),
                        Err(_) => (
                            Vec::new(),
                            None,
                            Some("无法安全读取 Agent 令牌，请检查凭证文件和目录权限".to_string()),
                        ),
                    }
                }
                Err(_) => (
                    Vec::new(),
                    None,
                    Some("无法安全读取 Agent 令牌，请检查凭证文件和目录权限".to_string()),
                ),
            };
        let development_home = profile.is_development().then(|| profile.home.clone());
        let (protected, write_protected, search_excluded) = if development_home.is_some() {
            let protected: Vec<PathBuf> = [
                "config.json",
                "token",
                LEGACY_AGENT_TOKEN_FILE,
                AGENT_TOKENS_FILE,
                super::remote_approval::REMOTE_APPROVAL_FILE,
                "desktop-state.json",
                "file-access.json",
                "file-name-index.json",
                "search-indexes",
                INDEX_MARKER,
                "everything",
                "audit.log",
                "server.log",
            ]
            .into_iter()
            .map(|item| profile.home.join(item))
            .map(normalize_protected)
            .collect();
            (protected.clone(), protected, Vec::new())
        } else {
            let sensitive = SensitiveRoots::from_host(&profile.home);
            let (protected, write_protected) = production_protection(&sensitive);
            (
                protected,
                write_protected,
                production_search_excluded(sensitive.user_home.as_deref()),
            )
        };
        let (policy, preserve_legacy_read_only, error) = match Self::load_settings(&settings_path) {
            Ok(settings) => match settings
                .policy
                .validate(&protected, development_home.as_deref())
            {
                Ok(()) => (
                    Some(settings.policy),
                    settings.preserve_legacy_read_only,
                    None,
                ),
                Err(error) => (None, false, Some(format!("文件授权配置需要修复：{error}"))),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => (None, false, None),
            Err(_) => (None, false, Some("无法读取本机文件授权配置".into())),
        };
        let error = error.or(credential_error);
        let initial_version = if tokens.is_empty() { 0 } else { 1 };
        (
            Arc::new(Self {
                settings_path,
                agent_tokens_path,
                protected,
                write_protected,
                search_excluded,
                development_home,
                active: RwLock::new(ActiveAccess {
                    policy,
                    preserve_legacy_read_only,
                    tokens,
                    tokens_version: initial_version,
                    blocked: error.is_some(),
                    cancel: Arc::new(AtomicBool::new(false)),
                }),
                last_used_flush: Mutex::new(None),
                health_probe: Mutex::new(None),
                identity_rate: Mutex::new(IdentityRateLimiter::default()),
                migrated_legacy_secret: Mutex::new(migrated_legacy_secret),
                pending_secrets: Mutex::new(HashMap::new()),
                index: Arc::new(SearchIndex::new(cache_path)),
                scoped_indexes: Mutex::new(VecDeque::new()),
                scoped_cache: profile.home.join("search-indexes"),
                index_home: profile.home.clone(),
                index_phase: RwLock::new(match std::fs::read(profile.home.join(INDEX_MARKER)) {
                    Ok(value) if value == b"cleared" => IndexPhase::Cleared,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => IndexPhase::Waiting,
                    _ => IndexPhase::ClearFailed,
                }),
                index_lifecycle: Arc::new(Mutex::new(IndexLifecycle::default())),
                #[cfg(windows)]
                everything: super::everything::Everything::discover(
                    &profile.home,
                    !profile.is_development(),
                ),
                #[cfg(target_os = "macos")]
                spotlight: super::spotlight::Spotlight::discover(&profile.home),
                search_slot: Arc::new(Semaphore::new(1)),
                legacy_requests: RwLock::new(()),
            }),
            error,
        )
    }

    pub(crate) fn take_migrated_legacy_secret(&self) -> Option<String> {
        self.migrated_legacy_secret.lock().unwrap().take()
    }

    fn load_settings(path: &Path) -> io::Result<AccessSettings> {
        let raw = std::fs::read_to_string(path)?;
        let settings: AccessSettings =
            serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(io::Error::other)?;
        if settings.version != VERSION {
            return Err(io::Error::other("不支持此文件授权配置版本"));
        }
        Ok(settings)
    }

    pub(crate) fn policy(&self) -> Option<AccessPolicy> {
        self.active.read().unwrap().policy.clone()
    }

    pub(crate) fn agent_enabled(&self) -> bool {
        !self.active.read().unwrap().tokens.is_empty()
    }

    pub(crate) fn agent_ready(&self) -> bool {
        let active = self.active.read().unwrap();
        let Some(policy) = active.policy.as_ref() else {
            return false;
        };
        if !has_agent_grant(policy) {
            return false;
        }
        active.tokens.iter().any(|item| {
            item.record.enabled && self.token_has_effective_grant_locked(policy, &item.record)
        })
    }

    #[cfg(test)]
    pub(crate) fn agent_tokens_path(&self) -> &Path {
        &self.agent_tokens_path
    }

    pub(crate) fn agent_token_version(&self) -> Option<String> {
        let active = self.active.read().unwrap();
        if active.tokens.is_empty() {
            return None;
        }
        let enabled_count = active.tokens.iter().filter(|t| t.record.enabled).count();
        Some(format!(
            "{}:{}:{enabled_count}",
            active.tokens_version,
            active.tokens.len()
        ))
    }

    pub(crate) fn agent_token_views(&self, global_exec_enabled: bool) -> Vec<AgentTokenView> {
        let active = self.active.read().unwrap();
        let policy = active.policy.as_ref();
        active
            .tokens
            .iter()
            .map(|item| self.build_token_view(policy, &item.record, global_exec_enabled))
            .collect()
    }

    fn build_token_view(
        &self,
        policy: Option<&AccessPolicy>,
        record: &AgentTokenRecord,
        global_exec_enabled: bool,
    ) -> AgentTokenView {
        let principal = AgentPrincipal::from_record(record);
        let search_roots = policy
            .and_then(|p| self.roots_for_policy_and_principal(p, &principal, Operation::Search))
            .unwrap_or_default();
        let read_roots = policy
            .and_then(|p| self.roots_for_policy_and_principal(p, &principal, Operation::Read))
            .unwrap_or_default();
        let write_roots = policy
            .and_then(|p| self.roots_for_policy_and_principal(p, &principal, Operation::Write))
            .unwrap_or_default();
        let effective_search = !search_roots.is_empty();
        let effective_read = !read_roots.is_empty();
        let effective_write = !write_roots.is_empty();
        let effective_exec = cfg!(windows)
            && global_exec_enabled
            && record.enabled
            && principal.allows_exec()
            && write_roots
                .iter()
                .any(|(alias, path)| read_roots.get(alias) == Some(path));
        let mut union = BTreeSet::new();
        for alias in search_roots
            .keys()
            .chain(read_roots.keys())
            .chain(write_roots.keys())
        {
            union.insert(alias.clone());
        }
        let has_effective_grant = effective_search || effective_read || effective_write;
        let has_pending_secret = self
            .pending_secrets
            .lock()
            .unwrap()
            .contains_key(&record.id);
        AgentTokenView {
            id: record.id.clone(),
            muse_name: record.muse_name.clone(),
            previous_muse_name: record.previous_muse_name.clone(),
            muse_name_updated_at: record.muse_name_updated_at.clone(),
            note: record.note.clone(),
            token_hint: record.token_hint.clone(),
            enabled: record.enabled,
            scopes: record.scopes,
            roots: record
                .roots
                .as_ref()
                .map(|set| set.iter().cloned().collect()),
            created_at: record.created_at.clone(),
            last_used_at: record.last_used_at.clone(),
            effective_search,
            effective_read,
            effective_write,
            effective_exec,
            effective_roots: union.into_iter().collect(),
            has_effective_grant,
            has_pending_secret,
        }
    }

    fn token_has_effective_grant_locked(
        &self,
        policy: &AccessPolicy,
        record: &AgentTokenRecord,
    ) -> bool {
        let principal = AgentPrincipal::from_record(record);
        [Operation::Search, Operation::Read, Operation::Write]
            .into_iter()
            .any(|op| {
                self.roots_for_policy_and_principal(policy, &principal, op)
                    .is_some_and(|roots| !roots.is_empty())
            })
    }

    pub(crate) fn authenticate_agent_readonly(
        &self,
        header: Option<&str>,
    ) -> Option<AgentPrincipal> {
        let active = self.active.read().unwrap();
        let idx = agent_tokens::authenticate_index(&active.tokens, header)?;
        Some(AgentPrincipal::from_record(&active.tokens[idx].record))
    }

    pub(crate) fn authenticate_agent(&self, header: Option<&str>) -> Option<AgentPrincipal> {
        let principal = self.authenticate_agent_readonly(header)?;
        self.touch_token_last_used(&principal.token_id);
        Some(principal)
    }

    fn touch_token_last_used(&self, token_id: &str) {
        self.pending_secrets.lock().unwrap().remove(token_id);
        let now_str = now_iso();
        let mut active = self.active.write().unwrap();
        let Some(item) = active.tokens.iter_mut().find(|t| t.record.id == token_id) else {
            return;
        };
        let previous = item.record.last_used_at.clone();
        item.record.last_used_at = Some(now_str);
        let should_flush = {
            let mut flush = self.last_used_flush.lock().unwrap();
            let now = Instant::now();
            if flush.is_none_or(|prev| now.duration_since(prev) >= LAST_USED_FLUSH_INTERVAL) {
                *flush = Some(now);
                true
            } else {
                false
            }
        };
        if should_flush
            && agent_tokens::save_store(&self.agent_tokens_path, &active.tokens).is_err()
        {
            // Keep memory state updated even if periodic last_used_at flush hits transient I/O.
            let _ = previous;
        }
    }

    pub(crate) fn flush_token_metadata(&self) {
        let active = self.active.read().unwrap();
        if !active.tokens.is_empty() && !active.blocked {
            let _ = agent_tokens::save_store(&self.agent_tokens_path, &active.tokens);
        }
    }

    #[cfg(test)]
    pub(crate) fn agent_auth(&self, header: Option<&str>) -> bool {
        self.authenticate_agent_readonly(header).is_some()
    }

    pub(crate) fn begin_health_probe(self: &Arc<Self>) -> (String, HealthProbeGuard) {
        let (secret, _, digest, _) = agent_tokens::generate_secret();
        *self.health_probe.lock().unwrap() = Some((digest, Instant::now() + HEALTH_PROBE_TTL));
        (
            secret,
            HealthProbeGuard {
                access: Arc::clone(self),
                digest,
            },
        )
    }

    pub(crate) fn authenticate_health_probe(&self, header: Option<&str>) -> bool {
        let Some(raw) = agent_tokens::extract_bearer(header) else {
            return false;
        };
        let (digest, _) = agent_tokens::hash_secret(raw);
        let mut guard = self.health_probe.lock().unwrap();
        let Some((expected, expires_at)) = *guard else {
            return false;
        };
        if Instant::now() > expires_at {
            *guard = None;
            return false;
        }
        expected.ct_eq(&digest).unwrap_u8() == 1
    }

    pub(crate) fn agent_search_generation(&self) -> Arc<AtomicBool> {
        self.active.read().unwrap().cancel.clone()
    }

    pub(crate) fn create_agent_token(
        &self,
        draft: AgentTokenDraft,
        global_exec_enabled: bool,
        protect: impl FnOnce(&str),
    ) -> Result<IssuedAgentToken, String> {
        let note = agent_tokens::sanitize_note(&draft.note).map_err(str::to_owned)?;
        let roots = agent_tokens::sanitize_roots(draft.roots).map_err(str::to_owned)?;
        if !draft.scopes.any_enabled() {
            return Err("请至少勾选一项令牌权限".into());
        }
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        if !active.policy.as_ref().is_some_and(has_agent_grant) {
            return Err("请先保存至少一项文件权限".into());
        }
        if active.tokens.len() >= MAX_AGENT_TOKENS {
            return Err(format!("最多只能创建 {MAX_AGENT_TOKENS} 个 Muse 专用令牌"));
        }
        let (secret, token_hash, digest, token_hint) = agent_tokens::generate_secret();
        let id = agent_tokens::generate_token_id();
        let record = AgentTokenRecord {
            id,
            muse_name: None,
            previous_muse_name: None,
            muse_name_updated_at: None,
            note,
            token_hash,
            token_hint,
            enabled: true,
            scopes: draft.scopes,
            roots,
            created_at: now_iso(),
            last_used_at: None,
        };
        let mut next = active.tokens.clone();
        next.push(LoadedAgentToken {
            record: record.clone(),
            digest,
        });
        agent_tokens::save_store(&self.agent_tokens_path, &next)
            .map_err(|_| "无法保存 Agent 令牌，原配置仍有效".to_string())?;
        protect(&secret);
        self.pending_secrets
            .lock()
            .unwrap()
            .insert(record.id.clone(), secret.clone());
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        let view = self.build_token_view(active.policy.as_ref(), &record, global_exec_enabled);
        Ok(IssuedAgentToken {
            token: view,
            secret,
        })
    }

    pub(crate) fn update_agent_token(
        &self,
        id: &str,
        update: AgentTokenUpdate,
        global_exec_enabled: bool,
    ) -> Result<AgentTokenView, String> {
        let note = agent_tokens::sanitize_note(&update.note).map_err(str::to_owned)?;
        let roots = agent_tokens::sanitize_roots(update.roots).map_err(str::to_owned)?;
        if !update.scopes.any_enabled() {
            return Err("请至少勾选一项令牌权限".into());
        }
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        let mut next = active.tokens.clone();
        let Some(entry) = next.iter_mut().find(|item| item.record.id == id) else {
            return Err("未找到指定的 Muse 专用令牌".into());
        };
        let search_affected = entry.record.enabled != update.enabled
            || entry.record.scopes.search != update.scopes.search
            || entry.record.roots != roots;
        entry.record.note = note;
        entry.record.enabled = update.enabled;
        entry.record.scopes = update.scopes;
        entry.record.roots = roots;
        let updated_record = entry.record.clone();
        agent_tokens::save_store(&self.agent_tokens_path, &next)
            .map_err(|_| "无法保存 Agent 令牌配置，原配置仍有效".to_string())?;
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        if search_affected {
            self.invalidate_search(&mut active);
        }
        Ok(self.build_token_view(active.policy.as_ref(), &updated_record, global_exec_enabled))
    }

    /// L1 紧急停用单个 Muse 专用令牌（不修改其目录或能力范围，仅立即设为禁用）。
    pub(crate) fn disable_agent_token_only(&self, id: &str) -> Result<Option<String>, String> {
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        let mut next = active.tokens.clone();
        let Some(entry) = next.iter_mut().find(|item| item.record.id == id) else {
            return Err("未找到指定的 Muse 专用令牌".into());
        };
        let label = entry
            .record
            .muse_name
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| (!entry.record.note.is_empty()).then(|| entry.record.note.clone()))
            .unwrap_or_else(|| entry.record.id.clone());
        if !entry.record.enabled {
            return Ok(None);
        }
        entry.record.enabled = false;
        agent_tokens::save_store(&self.agent_tokens_path, &next)
            .map_err(|_| "无法停用该 Muse 专用令牌，原配置仍有效".to_string())?;
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        self.invalidate_search(&mut active);
        Ok(Some(label))
    }

    pub(crate) fn rotate_agent_token(
        &self,
        id: &str,
        global_exec_enabled: bool,
        protect: impl FnOnce(&str),
    ) -> Result<IssuedAgentToken, String> {
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        let mut next = active.tokens.clone();
        let Some(entry) = next.iter_mut().find(|item| item.record.id == id) else {
            return Err("未找到指定的 Muse 专用令牌".into());
        };
        let (secret, token_hash, digest, token_hint) = agent_tokens::generate_secret();
        entry.record.token_hash = token_hash;
        entry.record.token_hint = token_hint;
        entry.digest = digest;
        let updated_record = entry.record.clone();
        agent_tokens::save_store(&self.agent_tokens_path, &next)
            .map_err(|_| "无法轮换 Agent 令牌，原令牌仍有效".to_string())?;
        protect(&secret);
        self.pending_secrets
            .lock()
            .unwrap()
            .insert(updated_record.id.clone(), secret.clone());
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        self.invalidate_search(&mut active);
        let view =
            self.build_token_view(active.policy.as_ref(), &updated_record, global_exec_enabled);
        Ok(IssuedAgentToken {
            token: view,
            secret,
        })
    }

    pub(crate) fn pending_agent_token_secret(&self, id: &str) -> Option<String> {
        self.pending_secrets.lock().unwrap().get(id).cloned()
    }

    pub(crate) fn clear_pending_secrets(&self) {
        self.pending_secrets.lock().unwrap().clear();
    }

    pub(crate) fn revoke_agent_token_by_id(&self, id: &str) -> Result<bool, String> {
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        let mut next = active.tokens.clone();
        let before = next.len();
        next.retain(|item| item.record.id != id);
        if next.len() == before {
            return Ok(false);
        }
        if next.is_empty() {
            match std::fs::remove_file(&self.agent_tokens_path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("无法撤销 Agent 令牌，原令牌仍有效".into()),
            }
        } else {
            agent_tokens::save_store(&self.agent_tokens_path, &next)
                .map_err(|_| "无法撤销 Agent 令牌，原令牌仍有效".to_string())?;
        }
        self.pending_secrets.lock().unwrap().remove(id);
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        self.invalidate_search(&mut active);
        Ok(true)
    }

    pub(crate) fn revoke_all_agent_tokens(&self) -> Result<(), String> {
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        match std::fs::remove_file(&self.agent_tokens_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("无法撤销 Agent 令牌，原令牌仍有效".into()),
        }
        self.pending_secrets.lock().unwrap().clear();
        active.tokens.clear();
        active.tokens_version = active.tokens_version.wrapping_add(1);
        self.invalidate_search(&mut active);
        Ok(())
    }

    pub(crate) fn update_client_identity(
        &self,
        token_id: &str,
        raw_name: &str,
    ) -> Result<ClientIdentityResult, IdentityUpdateError> {
        let name =
            agent_tokens::sanitize_muse_name(raw_name).map_err(IdentityUpdateError::Invalid)?;
        if !self
            .identity_rate
            .lock()
            .unwrap()
            .check(token_id, Instant::now())
        {
            return Err(IdentityUpdateError::RateLimited);
        }
        let _requests = self.legacy_requests.write().unwrap();
        let mut active = self.active.write().unwrap();
        let mut next = active.tokens.clone();
        let Some(entry) = next.iter_mut().find(|item| item.record.id == token_id) else {
            return Err(IdentityUpdateError::NotFound);
        };
        let previous = entry.record.muse_name.clone();
        if previous.as_deref() == Some(name.as_str()) {
            return Ok(ClientIdentityResult {
                name,
                previous_name: previous,
                changed: false,
            });
        }
        if let Some(prev) = previous.clone() {
            entry.record.previous_muse_name = Some(prev);
        }
        entry.record.muse_name = Some(name.clone());
        entry.record.muse_name_updated_at = Some(now_iso());
        agent_tokens::save_store(&self.agent_tokens_path, &next)
            .map_err(|_| IdentityUpdateError::SaveFailed)?;
        active.tokens = next;
        active.tokens_version = active.tokens_version.wrapping_add(1);
        Ok(ClientIdentityResult {
            name,
            previous_name: previous,
            changed: true,
        })
    }

    pub(crate) fn principal_by_id(&self, token_id: &str) -> Option<AgentPrincipal> {
        let active = self.active.read().unwrap();
        active
            .tokens
            .iter()
            .find(|item| item.record.enabled && item.record.id == token_id)
            .map(|item| AgentPrincipal::from_record(&item.record))
    }

    #[cfg(test)]
    pub(crate) fn issue_agent_token(&self, protect: impl FnOnce(&str)) -> Result<String, String> {
        let issued = self.create_agent_token(AgentTokenDraft::default(), false, protect)?;
        Ok(issued.secret)
    }

    fn resolve_scoped_subdir(&self, base: &Path, sub: &str, op: Operation) -> Option<PathBuf> {
        let candidate = base.join(sub.replace('/', std::path::MAIN_SEPARATOR_STR));
        reject_reparse_ancestors(&candidate).ok()?;
        let canonical_base = super::access::canonicalize_direct(base)?;
        let canonical = super::access::canonicalize_direct(&candidate)?;
        if !canonical.is_dir() || !inside(&canonical, &canonical_base) {
            return None;
        }
        if !self.agent_listing_entry_allowed(&canonical) {
            return None;
        }
        if op == Operation::Write && self.is_write_protected_path(&canonical) {
            return None;
        }
        Some(canonical)
    }

    fn roots_for_policy_and_principal(
        &self,
        policy: &AccessPolicy,
        principal: &AgentPrincipal,
        op: Operation,
    ) -> Option<BTreeMap<String, PathBuf>> {
        if !principal.allows_operation(op) {
            return None;
        }
        let local = self.operation_roots(policy, op);
        let mut roots = policy.roots_for(op, &local)?;
        let Some(entries) = principal.scope_entries() else {
            roots.retain(|_, path| self.agent_listing_entry_allowed(path));
            return (!roots.is_empty()).then_some(roots);
        };
        let mut scoped = BTreeMap::new();
        for entry in entries {
            let (alias, sub) = agent_tokens::split_root_scope(entry);
            let Some(base) = roots.get(alias) else {
                continue;
            };
            match sub {
                None => {
                    if self.agent_listing_entry_allowed(base) {
                        scoped.insert(alias.to_owned(), base.clone());
                    }
                }
                Some(rel) => {
                    if let Some(sub_path) = self.resolve_scoped_subdir(base, rel, op) {
                        scoped.insert(entry.clone(), sub_path);
                    }
                }
            }
        }
        (!scoped.is_empty()).then_some(scoped)
    }

    pub(crate) fn agent_roots(&self, op: Operation) -> Option<BTreeMap<String, PathBuf>> {
        let active = self.active.read().unwrap();
        let policy = active.policy.as_ref()?;
        let local = self.operation_roots(policy, op);
        let mut roots = policy.roots_for(op, &local)?;
        roots.retain(|_, path| self.agent_listing_entry_allowed(path));
        Some(roots)
    }

    pub(crate) fn agent_roots_for(
        &self,
        principal: &AgentPrincipal,
        op: Operation,
    ) -> Option<BTreeMap<String, PathBuf>> {
        let active = self.active.read().unwrap();
        let policy = active.policy.as_ref()?;
        self.roots_for_policy_and_principal(policy, principal, op)
    }

    pub(crate) fn principal_can_exec(&self, principal: &AgentPrincipal) -> bool {
        if !principal.allows_exec() {
            return false;
        }
        let read = self
            .agent_roots_for(principal, Operation::Read)
            .unwrap_or_default();
        self.agent_roots_for(principal, Operation::Write)
            .unwrap_or_default()
            .iter()
            .any(|(alias, path)| read.get(alias) == Some(path))
    }

    pub(crate) fn resolve_agent_target(
        &self,
        op: Operation,
        alias: &str,
        relative: &str,
    ) -> Result<PathBuf, &'static str> {
        self.resolve_agent_file(op, alias, relative)
            .map(|resolved| resolved.path)
    }

    fn protected_for(&self, op: Operation) -> &[PathBuf] {
        match op {
            Operation::Write => &self.write_protected,
            Operation::Search | Operation::Read => &self.protected,
        }
    }

    pub(crate) fn resolve_agent_file(
        &self,
        op: Operation,
        alias: &str,
        relative: &str,
    ) -> Result<super::path_guard::Resolved, &'static str> {
        let active = self.active.read().unwrap();
        let policy = active.policy.as_ref().ok_or(ERR_NOT_AUTHORIZED)?;
        policy.resolve_file(
            op,
            &self.operation_roots(policy, op),
            self.protected_for(op),
            alias,
            relative,
        )
    }

    pub(crate) fn resolve_agent_file_for(
        &self,
        principal: &AgentPrincipal,
        op: Operation,
        alias: &str,
        relative: &str,
    ) -> Result<super::path_guard::Resolved, &'static str> {
        if !principal.allows_operation(op) {
            return Err(ERR_NOT_AUTHORIZED);
        }
        let Some(entries) = principal.scope_entries() else {
            return self.resolve_agent_file(op, alias, relative);
        };
        if entries.contains(alias) {
            let (root_alias, prefix) = agent_tokens::split_root_scope(alias);
            let trimmed_rel = relative.trim_start_matches(['/', '\\']);
            let combined = match prefix {
                Some(prefix) if trimmed_rel.is_empty() => prefix.to_owned(),
                Some(prefix) => format!("{prefix}/{trimmed_rel}"),
                None => relative.to_owned(),
            };
            return self.resolve_agent_file(op, root_alias, &combined);
        }
        let norm_rel = relative.replace('\\', "/");
        let norm_trimmed = norm_rel.trim_matches('/');
        if norm_trimmed.is_empty()
            || norm_trimmed
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(ERR_NOT_AUTHORIZED);
        }
        let allowed_under_sub = entries.iter().any(|entry| {
            let (root_alias, sub) = agent_tokens::split_root_scope(entry);
            root_alias == alias
                && sub.is_some_and(|prefix| {
                    norm_trimmed == prefix
                        || norm_trimmed
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                })
        });
        if !allowed_under_sub {
            return Err(ERR_NOT_AUTHORIZED);
        }
        self.resolve_agent_file(op, alias, relative)
    }

    fn all_global_authorized_roots(&self) -> BTreeMap<String, PathBuf> {
        let mut combined = BTreeMap::new();
        for op in [Operation::Read, Operation::Search, Operation::Write] {
            if let Some(roots) = self.agent_roots(op) {
                for (alias, path) in roots {
                    combined.entry(alias).or_insert(path);
                }
            }
        }
        combined
    }

    fn dir_has_visible_subdirs(&self, dir: &Path) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten().take(64) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if self.agent_listing_entry_allowed(&path) {
                return true;
            }
        }
        false
    }

    pub(crate) fn list_authorized_roots(&self) -> Vec<AuthorizedFolderNode> {
        self.all_global_authorized_roots()
            .into_iter()
            .map(|(alias, path)| {
                let has_children = self.dir_has_visible_subdirs(&path);
                let display = clean_display_path(&path);
                AuthorizedFolderNode {
                    name: alias.clone(),
                    scope: alias.clone(),
                    alias,
                    relative: String::new(),
                    path: display,
                    has_children,
                }
            })
            .collect()
    }

    pub(crate) fn list_authorized_subfolders(
        &self,
        alias: &str,
        relative: Option<&str>,
    ) -> Result<Vec<AuthorizedFolderNode>, String> {
        const MAX_SUBFOLDERS: usize = 200;
        let roots = self.all_global_authorized_roots();
        let Some(base) = roots.get(alias) else {
            return Err("未找到对应的已授权目录".into());
        };
        let norm_parent = relative
            .map(|r| r.replace('\\', "/"))
            .unwrap_or_default()
            .trim_matches('/')
            .to_owned();
        let target = if norm_parent.is_empty() {
            base.clone()
        } else {
            if norm_parent
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
            {
                return Err("子目录路径无效".into());
            }
            self.resolve_scoped_subdir(base, &norm_parent, Operation::Read)
                .ok_or_else(|| "无法访问该子目录".to_string())?
        };
        let read_dir =
            std::fs::read_dir(&target).map_err(|_| "无法读取该目录的子文件夹".to_string())?;
        let mut children = Vec::new();
        for entry in read_dir.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.is_empty() || name.contains(['/', '\\', ':']) {
                continue;
            }
            let path = entry.path();
            if reject_reparse_ancestors(&path).is_err() || !self.agent_listing_entry_allowed(&path)
            {
                continue;
            }
            let child_rel = if norm_parent.is_empty() {
                name.clone()
            } else {
                format!("{norm_parent}/{name}")
            };
            let scope = format!("{alias}/{child_rel}");
            let has_children = self.dir_has_visible_subdirs(&path);
            let display = clean_display_path(&path);
            children.push(AuthorizedFolderNode {
                name,
                alias: alias.to_owned(),
                relative: child_rel,
                scope,
                path: display,
                has_children,
            });
            if children.len() >= MAX_SUBFOLDERS {
                break;
            }
        }
        children.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(children)
    }

    pub(crate) fn validate_openable_folder(
        &self,
        raw: &str,
        extra_allowed: &[PathBuf],
    ) -> Result<PathBuf, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("目录路径为空".into());
        }
        let target = PathBuf::from(trimmed);
        reject_reparse_ancestors(&target)
            .map_err(|_| "该目录包含受限链接，无法打开".to_string())?;
        let canonical = super::access::canonicalize_direct(&target)
            .filter(|p| p.is_dir())
            .ok_or_else(|| "目录不存在或无法访问".to_string())?;
        if self.is_protected_path(&canonical) {
            return Err("受保护目录不允许直接打开".into());
        }
        let in_authorized = self
            .all_global_authorized_roots()
            .values()
            .filter_map(|root| super::access::canonicalize_direct(root))
            .any(|root| inside(&canonical, &root));
        let in_extra = extra_allowed
            .iter()
            .filter_map(|p| super::access::canonicalize_direct(p))
            .any(|allowed| inside(&canonical, &allowed));
        if !in_authorized && !in_extra {
            return Err("仅支持打开已授权目录".into());
        }
        Ok(canonical)
    }
}

fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{stripped}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_owned();
        }
    }
    raw.into_owned()
}

impl AccessRuntime {
    pub(crate) fn is_protected_path(&self, path: &Path) -> bool {
        protected_path(path, &self.protected)
    }

    pub(crate) fn is_write_protected_path(&self, path: &Path) -> bool {
        protected_path(path, &self.write_protected)
    }

    /// 写保护路径全集：沙箱在工作区内授予写权限时必须跳过这些路径，
    /// 与文件 API 的保护口径保持一致（同一份清单，单一事实来源）。
    pub(crate) fn write_protected_paths(&self) -> &[PathBuf] {
        &self.write_protected
    }

    pub(crate) fn agent_listing_entry_allowed(&self, path: &Path) -> bool {
        !protected_path(path, &self.protected)
            && super::access::canonicalize_direct(path)
                .is_some_and(|canonical| !protected_path(&canonical, &self.protected))
    }

    #[cfg(test)]
    pub(crate) fn agent_desktop(&self) -> Option<AgentDesktopLocation> {
        self.agent_desktop_inner(None)
    }

    pub(crate) fn agent_desktop_for(
        &self,
        principal: &AgentPrincipal,
    ) -> Option<AgentDesktopLocation> {
        self.agent_desktop_inner(Some(principal))
    }

    fn agent_desktop_inner(
        &self,
        principal: Option<&AgentPrincipal>,
    ) -> Option<AgentDesktopLocation> {
        let path = match &self.development_home {
            Some(home) => home.join("files"),
            None => dirs::desktop_dir()?,
        };
        reject_reparse_ancestors(&path).ok()?;
        let desktop = std::fs::canonicalize(&path)
            .ok()
            .filter(|path| path.is_dir())?;
        let absolute_path = path.to_str()?.to_owned();
        for op in [Operation::Read, Operation::Search] {
            let roots = match principal {
                Some(p) => self.agent_roots_for(p, op),
                None => self.agent_roots(op),
            };
            let Some(roots) = roots else {
                continue;
            };
            for (root, base) in roots {
                let Ok(base) = std::fs::canonicalize(&base) else {
                    continue;
                };
                if !protected_path(&desktop, &[base.clone()]) {
                    continue;
                }
                let relative: PathBuf = desktop
                    .components()
                    .skip(base.components().count())
                    .collect();
                let Some(relative) = relative.to_str().map(|value| value.replace('\\', "/")) else {
                    continue;
                };
                let resolved = match principal {
                    Some(p) => self
                        .resolve_agent_file_for(p, op, &root, &relative)
                        .map(|r| r.path),
                    None => self.resolve_agent_target(op, &root, &relative),
                };
                if resolved.is_ok_and(|resolved| same_path(&resolved, &desktop)) {
                    return Some(AgentDesktopLocation {
                        root,
                        path: relative,
                        absolute_path,
                    });
                }
            }
        }
        None
    }

    pub(crate) fn validate(&self, policy: &AccessPolicy) -> Result<(), String> {
        policy
            .validate(&self.protected, self.development_home.as_deref())
            .map_err(str::to_owned)?;
        let mut seen_ids = std::collections::BTreeSet::new();
        for path in policy.roots.values() {
            let id =
                super::handle::directory_id(path).map_err(|_| "根目录必须是已存在的绝对目录")?;
            if !seen_ids.insert(id) {
                return Err("目录已添加".into());
            }
        }
        if policy.write == GrantScope::Folders {
            for (alias, path) in &policy.roots {
                if !policy.permits_folder(alias, Operation::Write) {
                    continue;
                }
                let canonical =
                    super::path_guard::canonical_non_strict(path).unwrap_or_else(|_| path.clone());
                if protected_path(path, &self.write_protected)
                    || protected_path(&canonical, &self.write_protected)
                {
                    return Err(super::access::ERR_PROTECTED.into());
                }
            }
        }
        let uses_all_local =
            [policy.search, policy.read, policy.write].contains(&GrantScope::AllLocal);
        if uses_all_local {
            let local = self.local_roots();
            if local.is_empty() {
                return Err("当前没有可用的本机磁盘".into());
            }
            if let Some(disks) = &policy.disks
                && disks.iter().any(|alias| !local.contains_key(alias))
            {
                return Err("所选磁盘当前不可用，请重新选择".into());
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn save(&self, policy: AccessPolicy, legacy_read_only: bool) -> Result<(), String> {
        self.save_and_reconcile(policy, legacy_read_only, || {})
    }

    pub(crate) fn save_and_reconcile(
        &self,
        policy: AccessPolicy,
        legacy_read_only: bool,
        reconcile: impl FnOnce(),
    ) -> Result<(), String> {
        let lifecycle = self.index_lifecycle.lock().unwrap();
        let _requests = self.legacy_requests.write().unwrap();
        let mut access = self.active.write().unwrap();
        let preserve_legacy_read_only =
            access.preserve_legacy_read_only || access.policy.is_none() && legacy_read_only;
        let bytes = serde_json::to_vec_pretty(&AccessSettings {
            version: VERSION,
            policy: policy.clone(),
            preserve_legacy_read_only,
        })
        .map_err(|_| "无法编码文件授权配置".to_string())?;
        super::storage::atomic_write(&self.settings_path, &bytes)
            .map_err(|_| "保存文件授权失败，原授权仍有效".to_string())?;
        let search_changed = access.policy.as_ref().is_none_or(|previous| {
            let local = self.local_roots();
            previous.roots_for(Operation::Search, &local)
                != policy.roots_for(Operation::Search, &local)
        });
        self.invalidate_search(&mut access);
        access.policy = Some(policy);
        access.preserve_legacy_read_only = preserve_legacy_read_only;
        access.blocked = false;
        drop(access);
        reconcile();
        drop(_requests);
        if search_changed {
            lifecycle.prewarm_cancel.store(true, Ordering::Release);
            self.stop_search_engine();
            let mut phase = self.index_phase.write().unwrap();
            if !phase.suspended() {
                *phase = IndexPhase::Waiting;
            }
        }
        Ok(())
    }

    pub(crate) fn prewarm_search(&self) {
        let (roots, cancel) = {
            let mut lifecycle = self.index_lifecycle.lock().unwrap();
            if lifecycle.stopped || self.index_phase.read().unwrap().suspended() {
                return;
            }
            let Some(policy) = self.policy() else { return };
            let local = self.operation_roots(&policy, Operation::Search);
            let Some(roots) = policy
                .roots_for(Operation::Search, &local)
                .filter(|roots| !roots.is_empty())
            else {
                return;
            };
            lifecycle.prewarm_cancel.store(true, Ordering::Release);
            lifecycle.prewarm_cancel = Arc::new(AtomicBool::new(false));
            (roots, lifecycle.prewarm_cancel.clone())
        };
        let authorized: Vec<_> = roots.values().cloned().collect();
        #[cfg(target_os = "macos")]
        if self.development_home.is_none() {
            prime_macos_priority_folders(&authorized, &cancel);
        }
        let request = SearchRequest {
            name: format!("MuseIndex-{}", token::generate()),
            limit: Some(1),
            ..Default::default()
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(600);
        loop {
            let result = {
                let _lifecycle = self.index_lifecycle.lock().unwrap();
                if cancel.load(Ordering::Acquire) {
                    return;
                }
                let result = self.run_index_search(
                    &self.index,
                    &roots,
                    &authorized,
                    &request,
                    &cancel,
                    &|_, _| false,
                );
                match &result {
                    Ok(response) => self.record_index_result(response),
                    Err(_) => *self.index_phase.write().unwrap() = IndexPhase::Unavailable,
                }
                result
            };
            if !result.is_ok_and(|response| response.scanning) {
                return;
            }
            if std::time::Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    pub(crate) fn index_status(&self) -> IndexStatus {
        IndexStatus {
            state: *self.index_phase.read().unwrap(),
            bytes: super::index_storage::bytes(&self.index_home),
        }
    }

    pub(crate) fn clear_index(&self) -> Result<(), String> {
        let lifecycle = self.index_lifecycle.lock().unwrap();
        super::storage::atomic_write(&self.index_home.join(INDEX_MARKER), b"clearing")
            .map_err(|error| format!("无法保存索引清除状态：{error}"))?;
        *self.index_phase.write().unwrap() = IndexPhase::Clearing;
        lifecycle.prewarm_cancel.store(true, Ordering::Release);
        self.cancel_search();
        self.stop_search_engine();
        self.index.reset();
        self.scoped_indexes.lock().unwrap().clear();
        let result = super::index_storage::clear(&self.index_home).and_then(|()| {
            super::storage::atomic_write(&self.index_home.join(INDEX_MARKER), b"cleared")
        });
        *self.index_phase.write().unwrap() = if result.is_ok() {
            IndexPhase::Cleared
        } else {
            IndexPhase::ClearFailed
        };
        result.map_err(|error| format!("清除本机索引失败，请重试：{error}"))
    }

    pub(crate) fn resume_index(&self) -> Result<(), String> {
        let _lifecycle = self.index_lifecycle.lock().unwrap();
        let mut phase = self.index_phase.write().unwrap();
        if *phase == IndexPhase::ClearFailed {
            return Err("请先重试清除本机索引".into());
        }
        if *phase == IndexPhase::Cleared {
            std::fs::remove_file(self.index_home.join(INDEX_MARKER))
                .map_err(|error| format!("无法恢复自动建库：{error}"))?;
            *phase = IndexPhase::Waiting;
        }
        Ok(())
    }

    fn record_index_result(&self, result: &SearchResponse) {
        *self.index_phase.write().unwrap() = if result.scanning {
            IndexPhase::Indexing
        } else if !result.complete {
            IndexPhase::Unavailable
        } else if matches!(
            result.backend,
            "everything_ntfs" | "everything_mixed" | "spotlight"
        ) {
            IndexPhase::Ready
        } else {
            IndexPhase::DirectorySearch
        };
    }

    pub(crate) fn shutdown_index(&self) {
        let mut lifecycle = self.index_lifecycle.lock().unwrap();
        lifecycle.stopped = true;
        lifecycle.prewarm_cancel.store(true, Ordering::Release);
        self.stop_search_engine();
    }

    /// 供应用内更新前临时停止托管索引进程（释放 Everything.exe 文件锁），
    /// 不将索引生命周期永久标记为 stopped，以便安装失败时可恢复预热。
    pub(crate) fn suspend_index_for_update(&self) {
        let lifecycle = self.index_lifecycle.lock().unwrap();
        lifecycle.prewarm_cancel.store(true, Ordering::Release);
        self.stop_search_engine();
    }

    pub(crate) fn ntfs_search_service(&self) -> Option<bool> {
        #[cfg(windows)]
        if self.everything.is_some() {
            return Some(self.development_home.is_none() && super::everything::service_running());
        }
        None
    }

    pub(crate) fn stop_search_engine(&self) {
        #[cfg(windows)]
        if let Some(engine) = &self.everything {
            engine.stop_managed();
        }
        #[cfg(target_os = "macos")]
        if let Some(engine) = &self.spotlight {
            engine.clear_cache();
            engine.stop_managed();
        }
    }

    pub(crate) fn cancel_search(&self) {
        let mut access = self.active.write().unwrap();
        self.invalidate_search(&mut access);
    }

    fn invalidate_search(&self, access: &mut ActiveAccess) {
        access.cancel.store(true, Ordering::Release);
        access.cancel = Arc::new(AtomicBool::new(false));
        self.changed_files();
    }

    pub(crate) fn changed_files(&self) {
        self.index.mark_dirty();
        for (_, index) in self.scoped_indexes.lock().unwrap().iter() {
            index.mark_dirty();
        }
    }

    fn scoped_index(
        &self,
        roots: &BTreeMap<String, PathBuf>,
        root: Option<&str>,
    ) -> Arc<SearchIndex> {
        let Some(root) = root else {
            return self.index.clone();
        };
        let mut hash = DefaultHasher::new();
        root.hash(&mut hash);
        roots.hash(&mut hash);
        let cache = self
            .scoped_cache
            .join(format!("{:016x}.json", hash.finish()));
        let mut indexes = self.scoped_indexes.lock().unwrap();
        let position = indexes.iter().position(|(path, _)| *path == cache);
        let index = position
            .and_then(|position| indexes.remove(position))
            .map(|(_, index)| index)
            .unwrap_or_else(|| Arc::new(SearchIndex::new(cache.clone())));
        indexes.push_back((cache, index.clone()));
        if indexes.len() > 6 {
            indexes.pop_front();
        }
        index
    }

    pub(crate) fn legacy_view(&self, mut config: BridgeConfig) -> BridgeConfig {
        let active = self.active.read().unwrap();
        if active.blocked {
            config.roots.clear();
            config.read_only = true;
            return config;
        }
        let Some(policy) = active.policy.as_ref() else {
            return config;
        };
        match policy.read {
            GrantScope::Off => config.roots.clear(),
            GrantScope::Folders if policy.mode == ScopeMode::Folders => {
                // This mode was explicitly selected for the existing file integration.
                config.roots.clone_from(&policy.roots);
                config
                    .roots
                    .retain(|name, _| policy.permits_folder(name, Operation::Read));
            }
            GrantScope::Folders => config.roots.retain(|name, path| {
                policy.permits_folder(name, Operation::Read)
                    && policy
                        .roots
                        .get(name)
                        .is_some_and(|granted| same_path(path, granted))
            }),
            GrantScope::AllLocal => {
                let fixed: Vec<_> = policy
                    .roots_for(Operation::Read, &self.local_roots())
                    .unwrap_or_default()
                    .into_values()
                    .collect();
                config.roots.retain(|_, path| {
                    protected_path(path, &fixed)
                        || super::access::canonicalize_direct(path)
                            .is_some_and(|canonical| protected_path(&canonical, &fixed))
                });
            }
        }
        config
            .roots
            .retain(|_, path| !protected_path(path, &self.protected));
        config.read_only = (active.preserve_legacy_read_only && config.read_only)
            || match policy.write {
                GrantScope::Off => true,
                GrantScope::Folders if policy.mode == ScopeMode::Folders => !config
                    .roots
                    .keys()
                    .any(|alias| policy.permits_folder(alias, Operation::Write)),
                GrantScope::Folders | GrantScope::AllLocal => config.read_only,
            };
        config
    }

    pub(crate) fn permits_legacy(&self, target: &Path, writing: bool) -> bool {
        let protected = if writing {
            &self.write_protected
        } else {
            &self.protected
        };
        if protected_path(target, protected) {
            return false;
        }
        let access = self.active.read().unwrap();
        if access.blocked {
            return false;
        }
        let Some(policy) = access.policy.as_ref() else {
            return true;
        };
        if policy.disks.is_some() {
            let operation = if writing {
                Operation::Write
            } else {
                Operation::Read
            };
            return policy
                .roots_for(operation, &self.local_roots())
                .is_some_and(|roots| roots.values().any(|root| inside(target, root)));
        }
        if !writing {
            return true;
        }
        match access.policy.as_ref().map(|policy| policy.write) {
            Some(GrantScope::Off) => false,
            Some(GrantScope::Folders) => access.policy.as_ref().is_some_and(|policy| {
                policy.roots.iter().any(|(alias, root)| {
                    policy.permits_folder(alias, Operation::Write) && inside(target, root)
                })
            }),
            Some(GrantScope::AllLocal) => {
                self.local_roots().values().any(|root| inside(target, root))
            }
            _ => true,
        }
    }

    pub(crate) fn verify_legacy_path(
        &self,
        root: &Path,
        relative: &str,
    ) -> Result<bool, &'static str> {
        if self.active.read().unwrap().policy.is_none() {
            return Ok(false);
        }
        let lexical = root.join(relative.replace('\\', "/"));
        super::access::reject_reparse_ancestors(&lexical)?;
        Ok(true)
    }

    fn local_roots(&self) -> BTreeMap<String, PathBuf> {
        if let Some(home) = &self.development_home {
            let fixture = home.join("files");
            return super::access::canonicalize_direct(&fixture)
                .into_iter()
                .map(|path| ("test-disk".into(), path))
                .collect();
        }
        fixed_local_roots()
    }

    pub(crate) fn local_disk_aliases(&self) -> Vec<String> {
        self.local_roots().into_keys().collect()
    }

    fn operation_roots(
        &self,
        policy: &AccessPolicy,
        operation: Operation,
    ) -> BTreeMap<String, PathBuf> {
        if policy.grant(operation) == GrantScope::AllLocal {
            self.local_roots()
        } else {
            BTreeMap::new()
        }
    }

    pub(crate) fn preserve_folder_access(
        &self,
        saved: &AccessPolicy,
        mut policy: AccessPolicy,
    ) -> Result<AccessPolicy, String> {
        use super::access::{FolderGrant, canonicalize_direct};

        let operations = [Operation::Search, Operation::Read, Operation::Write];
        let local_roots = self.local_roots();
        let authorized = operations.map(|operation| {
            saved
                .roots_for(operation, &local_roots)
                .into_iter()
                .flatten()
                .filter_map(|(_, root)| canonicalize_direct(&root))
                .collect::<Vec<_>>()
        });
        let grants = policy
            .roots
            .iter()
            .map(|(alias, path)| {
                let path = canonicalize_direct(path).ok_or("无法访问目录")?;
                let [search, read, write] = std::array::from_fn(|index| {
                    let operation = operations[index];
                    policy.grant(operation) == GrantScope::Folders
                        && policy.permits_folder(alias, operation)
                        && protected_path(&path, &authorized[index])
                        && (saved.grant(operation) != GrantScope::Folders
                            || !saved.roots.iter().any(|(alias, root)| {
                                !saved.permits_folder(alias, operation) && same_path(&path, root)
                            }))
                });
                Ok((
                    alias.clone(),
                    FolderGrant {
                        search,
                        read,
                        write,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, &str>>()?;
        policy.folder_grants = Some(grants);
        if !has_agent_grant(&policy) {
            return Err(
                "所选文件夹没有可保留的权限。请选择已授权的文件夹，或确认启用全部操作。".into(),
            );
        }
        Ok(policy)
    }

    pub(crate) async fn search_local(
        self: Arc<Self>,
        request: SearchRequest,
    ) -> Result<SearchResponse, String> {
        self.search(request, None)
            .await
            .map_err(|error| match error {
                AgentSearchError::Unauthorized | AgentSearchError::Forbidden => {
                    "尚未允许搜索本机文件".into()
                }
                AgentSearchError::Search(error) => error.to_string(),
                AgentSearchError::WorkerFailed => "本机文件搜索未完成".into(),
            })
    }

    pub(crate) async fn search_agent(
        self: Arc<Self>,
        header: &str,
        request: SearchRequest,
    ) -> Result<SearchResponse, AgentSearchError> {
        if self.authenticate_agent_readonly(Some(header)).is_none() {
            return Err(AgentSearchError::Unauthorized);
        }
        self.search(request, Some(header.to_owned())).await
    }

    async fn search(
        self: Arc<Self>,
        request: SearchRequest,
        agent_header: Option<String>,
    ) -> Result<SearchResponse, AgentSearchError> {
        let slot = self
            .search_slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| AgentSearchError::Search(SearchError::Busy))?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let lifecycle = self.index_lifecycle.lock().unwrap();
            let (policy, principal, cancel) = {
                let active = self.active.read().unwrap();
                let principal = match agent_header.as_deref() {
                    Some(header) => {
                        let idx = agent_tokens::authenticate_index(&active.tokens, Some(header))
                            .ok_or(AgentSearchError::Unauthorized)?;
                        Some(AgentPrincipal::from_record(&active.tokens[idx].record))
                    }
                    None => None,
                };
                let policy = active.policy.clone().ok_or(AgentSearchError::Forbidden)?;
                (policy, principal, active.cancel.clone())
            };
            if principal
                .as_ref()
                .is_some_and(|p| !p.allows_operation(Operation::Search))
            {
                return Err(AgentSearchError::Forbidden);
            }
            let local_roots = self.operation_roots(&policy, Operation::Search);
            let global_roots = policy
                .roots_for(Operation::Search, &local_roots)
                .filter(|roots| !roots.is_empty())
                .ok_or(AgentSearchError::Forbidden)?;
            // 与 read/list 相同的作用域交集：受限令牌按
            // roots_for_policy_and_principal 计算有效根——全根条目映射到根目录
            // 本身，子目录条目解析为子目录路径并以条目串为根键。旧实现仅按根
            // alias 用 allows_root 放行，会让只授权 alias/sub 的令牌扫到整个
            // 父根目录的文件名/路径/大小/时间戳（子目录令牌搜索越权）。
            let mut roots = match principal.as_ref() {
                Some(p) => self
                    .roots_for_policy_and_principal(&policy, p, Operation::Search)
                    .ok_or(AgentSearchError::Forbidden)?,
                None => global_roots.clone(),
            };
            let full_global_scope = roots == global_roots;
            let authorized_roots: Vec<_> = roots.values().cloned().collect();
            if let Some(root) = request.root.as_ref() {
                let path = roots
                    .remove(root)
                    .ok_or(AgentSearchError::Search(SearchError::Invalid))?;
                roots = BTreeMap::from([(root.clone(), path)]);
            }
            if self.index_phase.read().unwrap().suspended() {
                return Err(AgentSearchError::Search(SearchError::IndexCleared));
            }
            if lifecycle.stopped {
                return Err(AgentSearchError::Search(SearchError::Cancelled));
            }
            let index_scope_key = request
                .root
                .as_deref()
                .or((!full_global_scope).then_some("__scoped_token__"));
            let index = self.scoped_index(&roots, index_scope_key);
            let allows = |alias: &str, relative: &str| {
                if cancel.load(Ordering::Acquire) {
                    return false;
                }
                if let Some(p) = principal.as_ref()
                    && !p.allows_root(alias)
                {
                    return false;
                }
                // 命中以搜索根为基准：受限令牌的根键是作用域条目（alias 或
                // alias/sub），须拆回真实根 alias 并把子目录前缀拼回相对路径
                // 后再做保护校验，与 resolve_agent_file_for 的口径一致。
                let (root_alias, prefix) = agent_tokens::split_root_scope(alias);
                let combined = match prefix {
                    Some(prefix) if relative.is_empty() => prefix.to_owned(),
                    Some(prefix) => format!("{prefix}/{relative}"),
                    None => relative.to_owned(),
                };
                policy
                    .resolve(
                        Operation::Search,
                        &local_roots,
                        &self.protected,
                        root_alias,
                        &combined,
                    )
                    .ok()
                    .is_some_and(|path| path.exists())
            };
            let result = self.run_index_search(
                &index,
                &roots,
                &authorized_roots,
                &request,
                &cancel,
                &allows,
            );
            let _requests = self.legacy_requests.read().unwrap();
            if let Some(header) = agent_header.as_deref() {
                let Some(current) = self.authenticate_agent_readonly(Some(header)) else {
                    return Err(AgentSearchError::Unauthorized);
                };
                if !current.allows_operation(Operation::Search) {
                    return Err(AgentSearchError::Forbidden);
                }
            }
            if cancel.load(Ordering::Acquire) {
                return Err(AgentSearchError::Search(SearchError::Cancelled));
            }
            let result = result.map_err(AgentSearchError::Search)?;
            if full_global_scope
                && request.root.is_none()
                && request.cursor.is_none()
                && (result.complete || result.scanning)
            {
                self.record_index_result(&result);
            }
            if result.backend == "built_in"
                && result.scanning
                && let Some(worker) = index.claim_pending_scan(&cancel)
            {
                drop(_requests);
                let lifecycle = self.index_lifecycle.clone();
                tokio::task::spawn_blocking(move || {
                    loop {
                        {
                            let lifecycle = lifecycle.lock().unwrap();
                            if lifecycle.stopped || !index.advance_pending_scan(&worker, &cancel) {
                                break;
                            }
                        }
                        // Leave the index lock available to queries while the scan progresses.
                        std::thread::sleep(Duration::from_millis(15));
                    }
                });
            }
            Ok(result)
        })
        .await
        .map_err(|_| AgentSearchError::WorkerFailed)?
    }

    fn search_exclusions_for(&self, roots: &BTreeMap<String, PathBuf>) -> Vec<PathBuf> {
        let mut excluded = self.protected.clone();
        if self.development_home.is_some() {
            return excluded;
        }
        let canonical_roots: Vec<_> = roots
            .values()
            .map(|path| super::access::canonicalize_direct(path).unwrap_or_else(|| path.clone()))
            .collect();
        for path in self
            .search_excluded
            .iter()
            .cloned()
            .chain(dynamic_search_excluded())
        {
            // Only skip OS virtual/duplicate subtrees underneath the searched roots; never hide
            // an ancestor of an explicitly granted folder root.
            let covers_root = canonical_roots
                .iter()
                .any(|root| protected_path(root, std::slice::from_ref(&path)));
            if !covers_root {
                push_unique(&mut excluded, path);
            }
        }
        excluded
    }

    fn run_index_search(
        &self,
        index: &SearchIndex,
        roots: &BTreeMap<String, PathBuf>,
        _authorized_roots: &[PathBuf],
        request: &SearchRequest,
        cancel: &AtomicBool,
        allows: &impl Fn(&str, &str) -> bool,
    ) -> Result<SearchResponse, SearchError> {
        let excluded = self.search_exclusions_for(roots);
        #[cfg(windows)]
        if let Some(engine) = &self.everything
            && let Some(response) = index.search_everything(
                engine,
                roots,
                _authorized_roots,
                &excluded,
                request,
                cancel,
                allows,
            )?
        {
            return Ok(response);
        }
        #[cfg(target_os = "macos")]
        if let Some(engine) = &self.spotlight
            && let Some(response) = index.search_spotlight(
                engine,
                roots,
                _authorized_roots,
                &excluded,
                request,
                cancel,
                allows,
            )?
        {
            return Ok(response);
        }
        index.search(roots, &excluded, request, cancel, allows)
    }
}

fn normalize_protected(path: PathBuf) -> PathBuf {
    super::path_guard::canonical_non_strict(&path).unwrap_or(path)
}

fn production_search_excluded(user_home: Option<&Path>) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        // Avoid crawling APFS duplicate mounts (/System/Volumes/Data), OS/app bundles,
        // virtual device filesystems, and macOS hidden Library/TCC-protected containers
        // (iCloud Drive Mobile Documents, CloudStorage, Containers, Photos library, Caches).
        // Direct read/list requests into non-protected paths still work when requested explicitly.
        let mut excluded = Vec::new();
        for path in [
            "/System",
            "/Library",
            "/Applications",
            "/usr",
            "/bin",
            "/sbin",
            "/private",
            "/dev",
            "/cores",
            "/.vol",
            "/.nofollow",
            "/.resolve",
        ] {
            push_unique(&mut excluded, PathBuf::from(path));
        }
        if let Some(home) = user_home {
            push_unique(&mut excluded, home.join("Library"));
            push_unique(
                &mut excluded,
                home.join("Pictures/Photos Library.photoslibrary"),
            );
        }
        excluded
    }
    #[cfg(target_os = "linux")]
    {
        let _ = user_home;
        let mut excluded = Vec::new();
        for path in ["/proc", "/sys", "/dev", "/run", "/lost+found"] {
            push_unique(&mut excluded, PathBuf::from(path));
        }
        excluded
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = user_home;
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn prime_macos_priority_folders(authorized: &[PathBuf], cancel: &AtomicBool) {
    // Touch Desktop, Documents, and Downloads upfront before recursive scanning so any
    // macOS TCC folder prompts appear immediately and back-to-back instead of straggling
    // behind full directory tree scans. When Full Disk Access is granted, this takes <1ms.
    for dir in [
        dirs::desktop_dir(),
        dirs::document_dir(),
        dirs::download_dir(),
    ]
    .into_iter()
    .flatten()
    {
        if cancel.load(Ordering::Acquire) {
            return;
        }
        if protected_path(&dir, authorized)
            && reject_reparse_ancestors(&dir).is_ok()
            && dir.is_dir()
        {
            let _ = std::fs::read_dir(&dir);
        }
    }
}

#[cfg(target_os = "macos")]
fn dynamic_search_excluded() -> Vec<PathBuf> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: passing null/0 queries the number of mounted filesystems.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return Vec::new();
    }
    let capacity = count as usize + 4;
    let mut stats = vec![unsafe { std::mem::zeroed::<libc::statfs>() }; capacity];
    let bytes = match i32::try_from(stats.len() * std::mem::size_of::<libc::statfs>()) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    // SAFETY: `stats` holds `bytes` bytes of writable `statfs` storage.
    let written = unsafe { libc::getfsstat(stats.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if written <= 0 {
        return Vec::new();
    }
    let mut excluded = Vec::new();
    for stat in &stats[..(written as usize).min(stats.len())] {
        // SAFETY: `f_mntonname` is a NUL-terminated buffer populated by the kernel.
        let mount = unsafe { CStr::from_ptr(stat.f_mntonname.as_ptr()) };
        let path = PathBuf::from(OsStr::from_bytes(mount.to_bytes()));
        if path.parent() != Some(Path::new("/Volumes")) {
            continue;
        }
        let is_local = (stat.f_flags & (libc::MNT_LOCAL as u32)) != 0;
        let is_hidden = (stat.f_flags & (libc::MNT_DONTBROWSE as u32)) != 0;
        if !is_local || is_hidden {
            push_unique(&mut excluded, path);
        }
    }
    excluded
}

#[cfg(not(target_os = "macos"))]
fn dynamic_search_excluded() -> Vec<PathBuf> {
    Vec::new()
}

fn macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()? != "Contents" {
        return None;
    }
    let bundle = contents_dir.parent()?;
    (bundle.extension().and_then(|ext| ext.to_str()) == Some("app")).then(|| bundle.to_path_buf())
}

struct SensitiveRoots {
    profile_home: PathBuf,
    user_home: Option<PathBuf>,
    roaming_app_data: Option<PathBuf>,
    local_app_data: Option<PathBuf>,
    documents: Option<PathBuf>,
    desktop: Option<PathBuf>,
    downloads: Option<PathBuf>,
    program_data: Option<PathBuf>,
    system_root: Option<PathBuf>,
    program_files: Vec<PathBuf>,
    current_exe: Option<PathBuf>,
}

impl SensitiveRoots {
    fn from_host(profile_home: &Path) -> Self {
        let env_path = |key: &str| {
            std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let program_files = ["ProgramFiles", "ProgramFiles(x86)"]
            .into_iter()
            .filter_map(env_path)
            .collect();
        Self {
            profile_home: profile_home.to_path_buf(),
            user_home: dirs::home_dir(),
            roaming_app_data: dirs::config_dir(),
            local_app_data: dirs::data_local_dir(),
            documents: dirs::document_dir(),
            desktop: dirs::desktop_dir(),
            downloads: dirs::download_dir(),
            program_data: env_path("ProgramData"),
            system_root: env_path("SystemRoot"),
            program_files,
            current_exe: std::env::current_exe().ok(),
        }
    }
}

fn push_unique(list: &mut Vec<PathBuf>, path: PathBuf) {
    let normalized = normalize_protected(path);
    if !list.iter().any(|existing| existing == &normalized) {
        list.push(normalized);
    }
}

fn production_protection(env: &SensitiveRoots) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut protected = Vec::new();
    push_unique(&mut protected, env.profile_home.clone());
    if let Some(home) = &env.user_home {
        // .gemini holds the Antigravity (agy) config, including MCP server
        // launch definitions: overwriting it plants code that runs at the
        // next agy start, so the whole directory is credential-grade.
        for dir in [
            ".ssh", ".aws", ".gnupg", ".docker", ".kube", ".azure", ".gemini",
        ] {
            push_unique(&mut protected, home.join(dir));
        }
        // gcloud credentials (standard location; Windows also uses Roaming, see below).
        push_unique(&mut protected, home.join(".config").join("gcloud"));
        // Package-manager config files can embed auth tokens: block reads and
        // searches too, not just writes. .git-credentials and .netrc are the
        // same class (plaintext tokens / passwords in the home root).
        for file in [".npmrc", ".pypirc", ".git-credentials", ".netrc"] {
            push_unique(&mut protected, home.join(file));
        }
        // Firefox credentials on Linux (logins.json / key4.db in the profile store).
        #[cfg(target_os = "linux")]
        push_unique(&mut protected, home.join(".mozilla").join("firefox"));
        // macOS Keychain store.
        #[cfg(target_os = "macos")]
        push_unique(&mut protected, home.join("Library").join("Keychains"));
    }
    // Browser credential stores follow each platform's config / local-data
    // layout (dirs::config_dir / dirs::data_local_dir), so non-Windows hosts
    // never carry Windows-only paths.
    #[cfg(windows)]
    if let Some(roaming) = &env.roaming_app_data {
        // gcloud credentials on Windows live under %APPDATA%\gcloud.
        push_unique(&mut protected, roaming.join("gcloud"));
        // Firefox credentials (logins.json / key4.db inside each profile).
        // Profile directory names are arbitrary, so protect the container.
        push_unique(
            &mut protected,
            roaming.join("Mozilla").join("Firefox").join("Profiles"),
        );
        // Windows DPAPI master keys and the Credential Manager / Vault
        // stores: whoever reads these can unwrap every DPAPI-sealed secret
        // of the user (browser cookies included).
        for dir in ["Protect", "Credentials", "Vault"] {
            push_unique(&mut protected, roaming.join("Microsoft").join(dir));
        }
        // Opera keeps its profile containers (Opera Stable / Opera GX
        // Stable, each with its own Login Data) directly under
        // %APPDATA%\Opera Software; there is no "User Data" level.
        push_unique(&mut protected, roaming.join("Opera Software"));
    }
    #[cfg(windows)]
    if let Some(local) = &env.local_app_data {
        // Chromium credential stores: the Local State encryption key plus each
        // profile's Login Data / Web Data / Network\Cookies. Profile directory
        // names are arbitrary, so protect the whole User Data container.
        push_unique(
            &mut protected,
            local.join("Google").join("Chrome").join("User Data"),
        );
        push_unique(
            &mut protected,
            local.join("Microsoft").join("Edge").join("User Data"),
        );
        push_unique(
            &mut protected,
            local
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
        );
        // Vivaldi keeps the standard Chromium layout under its own vendor dir.
        push_unique(&mut protected, local.join("Vivaldi").join("User Data"));
    }
    #[cfg(target_os = "macos")]
    if let Some(roaming) = &env.roaming_app_data {
        // roaming_app_data resolves to ~/Library/Application Support on macOS,
        // where Chromium profiles have no "User Data" level.
        push_unique(&mut protected, roaming.join("Google").join("Chrome"));
        push_unique(&mut protected, roaming.join("Microsoft Edge"));
        push_unique(&mut protected, roaming.join("Vivaldi"));
        push_unique(&mut protected, roaming.join("Firefox").join("Profiles"));
    }
    #[cfg(target_os = "linux")]
    if let Some(roaming) = &env.roaming_app_data {
        // roaming_app_data resolves to ~/.config on Linux.
        for dir in ["google-chrome", "chromium", "microsoft-edge", "vivaldi"] {
            push_unique(&mut protected, roaming.join(dir));
        }
    }

    let mut write_protected = protected.clone();
    if let Some(roaming) = &env.roaming_app_data {
        push_unique(
            &mut write_protected,
            roaming.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    if let Some(program_data) = &env.program_data {
        push_unique(
            &mut write_protected,
            program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        );
    }
    if let Some(system_root) = &env.system_root {
        push_unique(&mut write_protected, system_root.clone());
    }
    for dir in &env.program_files {
        push_unique(&mut write_protected, dir.clone());
    }
    if let Some(local) = &env.local_app_data {
        push_unique(&mut write_protected, local.join("Programs"));
    }
    if let Some(documents) = &env.documents {
        // PowerShell profile directories hold startup scripts that run at
        // every shell launch; they can also embed hardcoded secrets, and an
        // agent has no legitimate need to read them — full protection, not
        // just write protection (P5 upgrade). write_protected is cloned from
        // protected before this point, so push into both lists explicitly.
        for dir in ["PowerShell", "WindowsPowerShell"] {
            push_unique(&mut protected, documents.join(dir));
            push_unique(&mut write_protected, documents.join(dir));
        }
    }
    if let Some(home) = &env.user_home {
        // .gitconfig can carry credential helpers / include paths, and the
        // shell startup scripts run at every shell launch: same upgrade to
        // full protection (read + search + write).
        for file in [
            ".gitconfig",
            ".bashrc",
            ".bash_profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".profile",
        ] {
            push_unique(&mut protected, home.join(file));
            push_unique(&mut write_protected, home.join(file));
        }
        #[cfg(target_os = "macos")]
        push_unique(&mut write_protected, home.join("Library/LaunchAgents"));
        #[cfg(target_os = "linux")]
        {
            push_unique(&mut write_protected, home.join(".config/autostart"));
            push_unique(&mut write_protected, home.join(".config/systemd/user"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        for dir in [
            "/System",
            "/Library",
            "/Applications",
            "/usr",
            "/bin",
            "/sbin",
            "/etc",
            "/private/etc",
            "/private/var/db",
        ] {
            push_unique(&mut write_protected, PathBuf::from(dir));
        }
    }
    #[cfg(target_os = "linux")]
    {
        for dir in [
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/boot", "/sys", "/proc", "/dev",
        ] {
            push_unique(&mut write_protected, PathBuf::from(dir));
        }
    }
    if let Some(exe) = &env.current_exe
        && let Some(exe_dir) = exe.parent()
    {
        if let Some(bundle) = macos_app_bundle(exe) {
            push_unique(&mut write_protected, bundle);
        } else {
            let shared_roots = [
                env.user_home.as_deref(),
                env.desktop.as_deref(),
                env.downloads.as_deref(),
                env.documents.as_deref(),
            ];
            let is_shared_dir = super::access::is_drive_root(exe_dir)
                || shared_roots
                    .into_iter()
                    .flatten()
                    .any(|shared| same_path(exe_dir, shared));
            if is_shared_dir {
                push_unique(&mut write_protected, exe.clone());
                push_unique(&mut write_protected, exe_dir.join("everything"));
            } else {
                push_unique(&mut write_protected, exe_dir.to_path_buf());
            }
        }
    }

    (protected, write_protected)
}

fn has_agent_grant(policy: &AccessPolicy) -> bool {
    [Operation::Search, Operation::Read, Operation::Write]
        .into_iter()
        .any(|operation| match policy.grant(operation) {
            GrantScope::Off => false,
            GrantScope::Folders => policy
                .roots
                .keys()
                .any(|alias| policy.permits_folder(alias, operation)),
            GrantScope::AllLocal => policy.mode == ScopeMode::Full,
        })
}

fn same_path(a: &Path, b: &Path) -> bool {
    super::path_guard::canonical_non_strict(a)
        .ok()
        .is_some_and(|a| super::path_guard::canonical_non_strict(b).is_ok_and(|b| a == b))
}

fn inside(path: &Path, root: &Path) -> bool {
    super::path_guard::canonical_non_strict(root).is_ok_and(|root| path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::super::agent_tokens::AgentTokenScopes;
    use super::*;
    use crate::profile::ProfileKind;

    struct Fixture(RuntimeProfile);

    impl Fixture {
        fn new() -> Self {
            let home =
                std::env::temp_dir().join(format!("muse-agent-access-test-{}", token::generate()));
            let profile = RuntimeProfile {
                kind: ProfileKind::Development,
                home,
                onboarding_qa: true,
            };
            profile.initialize_development().unwrap();
            Self(profile)
        }

        fn open(&self) -> Arc<AccessRuntime> {
            let (runtime, error) = AccessRuntime::open(&self.0);
            assert!(error.is_none());
            runtime
        }

        fn full_search() -> AccessPolicy {
            AccessPolicy {
                mode: ScopeMode::Full,
                search: GrantScope::AllLocal,
                ..AccessPolicy::default()
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0.home);
        }
    }

    #[test]
    fn directory_grants_follow_volume_case_semantics() {
        let fixture = Fixture::new();
        let upper = fixture.0.home.join("Project");
        let lower = fixture.0.home.join("project");
        std::fs::create_dir(&upper).unwrap();
        let distinct = match std::fs::create_dir(&lower) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(
            super::super::handle::directory_id(&upper).unwrap()
                != super::super::handle::directory_id(&lower).unwrap(),
            distinct
        );
        let grant = super::super::access::FolderGrant {
            search: false,
            read: true,
            write: false,
        };
        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            roots: [("upper".into(), upper), ("lower".into(), lower)].into(),
            folder_grants: Some(
                [
                    ("upper".into(), grant),
                    (
                        "lower".into(),
                        super::super::access::FolderGrant {
                            write: true,
                            ..grant
                        },
                    ),
                ]
                .into(),
            ),
            ..Default::default()
        };
        let access = fixture.open();
        if distinct {
            access.validate(&policy).unwrap();
            access.save(policy, false).unwrap();
            let reopened = fixture.open();
            assert!(
                reopened
                    .resolve_agent_file(Operation::Write, "upper", "check")
                    .is_err()
            );
            assert!(
                reopened
                    .resolve_agent_file(Operation::Write, "lower", "check")
                    .is_ok()
            );
        } else {
            assert_eq!(access.validate(&policy).unwrap_err(), "目录已添加");
        }
    }

    #[tokio::test]
    async fn cleared_index_stays_cleared_on_restart_and_policy_change() {
        let fixture = Fixture::new();
        let mut access = fixture.open();
        #[cfg(windows)]
        {
            Arc::get_mut(&mut access).unwrap().everything = None;
        }
        access.save(Fixture::full_search(), false).unwrap();
        let secret = access.issue_agent_token(|_| {}).unwrap();
        let author = format!("Bearer {secret}");
        let path = fixture.0.home.join("file-name-index.json");
        access.prewarm_search();
        assert!(path.is_file());
        assert_eq!(access.index_status().state, IndexPhase::DirectorySearch);

        let scoped = fixture.0.home.join("search-indexes");
        std::fs::create_dir(&scoped).unwrap();
        let managed = scoped.join("1234567890abcdef.json");
        let owned = scoped.join("unrelated.json");
        std::fs::write(&managed, "managed").unwrap();
        std::fs::write(&owned, "sample to preserve").unwrap();
        access.clear_index().unwrap();
        assert!(!path.exists() && !managed.exists() && owned.is_file());
        assert_eq!(access.index_status().bytes, Some(0));
        drop(access);

        let mut access = fixture.open();
        #[cfg(windows)]
        {
            Arc::get_mut(&mut access).unwrap().everything = None;
        }
        assert_eq!(access.index_status().state, IndexPhase::Cleared);
        access.save(Fixture::full_search(), false).unwrap();
        access.prewarm_search();
        let request = SearchRequest {
            name: "hello.txt".into(),
            ..SearchRequest::default()
        };
        assert!(matches!(
            access.clone().search_agent(&author, request.clone()).await,
            Err(AgentSearchError::Search(SearchError::IndexCleared))
        ));
        assert!(!path.exists());

        access.resume_index().unwrap();
        access.prewarm_search();
        assert!(path.is_file());
        let answer = access.search_agent(&author, request).await.unwrap();
        assert_eq!(answer.hits[0].path, "hello.txt");
    }

    #[test]
    fn agent_credential_is_explicit_separate_persistent_and_revocable() {
        let fixture = Fixture::new();
        let runtime = fixture.open();
        assert!(runtime.issue_agent_token(|_| panic!("no grant")).is_err());
        runtime.save(Fixture::full_search(), false).unwrap();
        assert!(!runtime.agent_ready());
        assert!(!fixture.open().agent_enabled());
        let mut redaction = String::new();
        let issued = runtime
            .create_agent_token(
                AgentTokenDraft {
                    note: "backend".into(),
                    scopes: AgentTokenScopes::default(),
                    roots: None,
                },
                false,
                |secret| redaction = secret.into(),
            )
            .unwrap();
        let first = format!("Bearer {redaction}");
        assert!(runtime.agent_ready());
        assert!(runtime.agent_auth(Some(&first)));
        assert!(fixture.open().agent_auth(Some(&first)));
        assert!(!runtime.agent_auth(Some(&format!("Bearer {}", token::generate()))));
        // Store must never contain plaintext secret on disk
        let raw_store = std::fs::read_to_string(runtime.agent_tokens_path()).unwrap();
        assert!(!raw_store.contains(&redaction));
        let generation = runtime.agent_search_generation();
        let rotated = runtime
            .rotate_agent_token(&issued.token.id, false, |_| {})
            .unwrap();
        assert!(generation.load(Ordering::Acquire));
        assert!(!runtime.agent_auth(Some(&first)));
        let second = format!("Bearer {}", rotated.secret);
        assert!(fixture.open().agent_auth(Some(&second)));
        runtime.revoke_all_agent_tokens().unwrap();
        assert!(!runtime.agent_enabled());
        assert!(!runtime.agent_auth(Some(&second)));
        assert!(!fixture.open().agent_enabled());
    }

    #[test]
    fn legacy_plaintext_agent_token_migrates_to_hashed_store_and_deletes_old_file() {
        let fixture = Fixture::new();
        let legacy_secret = format!("mfa_{}", token::generate());
        let legacy_path = fixture.0.home.join(LEGACY_AGENT_TOKEN_FILE);
        token::save(&legacy_path, &legacy_secret).unwrap();

        let runtime = fixture.open();
        assert!(
            !legacy_path.exists(),
            "old plaintext file should be removed"
        );
        assert!(runtime.agent_tokens_path().is_file());
        assert_eq!(
            runtime.take_migrated_legacy_secret().as_deref(),
            Some(legacy_secret.as_str())
        );
        assert!(runtime.take_migrated_legacy_secret().is_none());

        let raw_store = std::fs::read_to_string(runtime.agent_tokens_path()).unwrap();
        assert!(!raw_store.contains(&legacy_secret));
        let header = format!("Bearer {legacy_secret}");
        let principal = runtime.authenticate_agent_readonly(Some(&header)).unwrap();
        assert_eq!(principal.token_id, "legacy-default");

        // Reopening loads hashed store without needing legacy file
        let reopened = fixture.open();
        assert!(reopened.take_migrated_legacy_secret().is_none());
        assert!(
            reopened
                .authenticate_agent_readonly(Some(&header))
                .is_some()
        );
    }

    #[tokio::test]
    async fn search_cannot_grant_content_access_and_revoke_invalidates_it() {
        let fixture = Fixture::new();
        let runtime = fixture.open();
        runtime.save(Fixture::full_search(), false).unwrap();
        let secret = runtime.issue_agent_token(|_| {}).unwrap();
        let header = format!("Bearer {secret}");
        assert!(runtime.agent_roots(Operation::Read).is_none());
        assert!(runtime.agent_roots(Operation::Write).is_none());
        assert_eq!(
            runtime.resolve_agent_target(Operation::Read, "test-disk", "hello.txt"),
            Err(ERR_NOT_AUTHORIZED)
        );
        let desktop = runtime.agent_desktop().unwrap();
        assert_eq!(desktop.root, "test-disk");
        assert!(desktop.path.is_empty());
        assert!(same_path(
            Path::new(&desktop.absolute_path),
            &fixture.0.home.join("files")
        ));
        let request = SearchRequest {
            name: "hello.txt".into(),
            ..Default::default()
        };
        let result = runtime
            .clone()
            .search_agent(&header, request.clone())
            .await
            .unwrap();
        assert_eq!(result.hits.len(), 1);
        assert_eq!(result.hits[0].path, "hello.txt");
        runtime.save(AccessPolicy::default(), false).unwrap();
        assert!(runtime.agent_enabled());
        assert!(!runtime.agent_ready());
        assert!(runtime.agent_desktop().is_none());
        assert!(matches!(
            runtime.clone().search_agent(&header, request.clone()).await,
            Err(AgentSearchError::Forbidden)
        ));
        runtime.revoke_all_agent_tokens().unwrap();
        assert!(matches!(
            runtime.clone().search_agent(&header, request).await,
            Err(AgentSearchError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn selected_search_root_has_a_separate_index_and_coverage() {
        let fixture = Fixture::new();
        let work = fixture.0.home.join("files");
        let other = fixture.0.home.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("hello.txt"), "other scope").unwrap();
        let runtime = fixture.open();
        runtime
            .save(
                AccessPolicy {
                    roots: BTreeMap::from([("work".into(), work), ("other".into(), other)]),
                    search: GrantScope::Folders,
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let response = runtime
            .clone()
            .search_local(SearchRequest {
                root: Some("work".into()),
                name: "hello.txt".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(response.complete);
        assert_eq!(response.scopes.len(), 1);
        assert_eq!(response.scopes[0].root, "work");
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.hits[0].root, "work");
        assert!(!fixture.0.home.join("file-name-index.json").exists());
    }

    #[test]
    fn agent_credential_file_is_hidden_even_with_parent_grant() {
        let fixture = Fixture::new();
        let runtime = fixture.open();
        let policy = AccessPolicy {
            roots: [("profile".into(), fixture.0.home.clone())].into(),
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            ..AccessPolicy::default()
        };
        runtime.validate(&policy).unwrap();
        runtime.save(policy, false).unwrap();
        runtime.issue_agent_token(|_| {}).unwrap();
        assert!(!runtime.agent_listing_entry_allowed(runtime.agent_tokens_path()));
        for file in [AGENT_TOKENS_FILE, LEGACY_AGENT_TOKEN_FILE] {
            for operation in [Operation::Read, Operation::Write] {
                assert_eq!(
                    runtime.resolve_agent_target(operation, "profile", file),
                    Err(super::super::access::ERR_PROTECTED)
                );
            }
        }
    }

    #[test]
    fn production_protection_blocks_credentials_and_sensitive_writes_only() {
        let raw_root =
            std::env::temp_dir().join(format!("muse-sensitive-test-{}", token::generate()));
        std::fs::create_dir_all(&raw_root).unwrap();
        // GitHub Actions windows-latest 的 %TEMP% 含 8.3 短路径（RUNNER~1）；先规范化再构造预期路径。
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let home = root.join("Users/Alice");
        let documents = home.join("Documents");
        let desktop = home.join("Desktop");
        let downloads = home.join("Downloads");
        let roaming = home.join("AppData/Roaming");
        let local = home.join("AppData/Local");
        let startup = roaming.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        let ps_profile = documents.join("PowerShell");
        let ssh = home.join(".ssh");
        let app_dir = root.join("Portable/MuseLink");
        let project = desktop.join("MyProject");
        for dir in [
            &home,
            &documents,
            &desktop,
            &downloads,
            &startup,
            &ps_profile,
            &ssh,
            &app_dir,
            &project,
            &local,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let exe = app_dir.join("muse-connector.exe");
        std::fs::write(&exe, b"bin").unwrap();

        let env = SensitiveRoots {
            profile_home: home.join(".muse-bridge"),
            user_home: Some(home.clone()),
            roaming_app_data: Some(roaming.clone()),
            local_app_data: Some(local.clone()),
            documents: Some(documents.clone()),
            desktop: Some(desktop.clone()),
            downloads: Some(downloads.clone()),
            program_data: Some(root.join("ProgramData")),
            system_root: Some(root.join("Windows")),
            program_files: vec![root.join("Program Files")],
            current_exe: Some(exe.clone()),
        };
        let (protected, write_protected) = production_protection(&env);

        // 凭证私钥目录：读写搜全部保护
        assert!(protected_path(&ssh.join("id_ed25519"), &protected));
        assert!(protected_path(&ssh.join("id_ed25519"), &write_protected));

        // 云与包管理凭证：目录型（.docker/.kube/.azure/gcloud）与文件型（.npmrc/.pypirc）读写搜全部保护
        for target in [
            home.join(".docker").join("config.json"),
            home.join(".kube").join("config"),
            home.join(".azure").join("accessTokens.json"),
            home.join(".config").join("gcloud").join("credentials.db"),
            home.join(".npmrc"),
            home.join(".pypirc"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // AI 工具配置与遗留凭据文件：.gemini（agy 配置）整目录、.git-credentials / .netrc
        for target in [
            home.join(".gemini").join("config").join("mcp_config.json"),
            home.join(".git-credentials"),
            home.join(".netrc"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // Windows DPAPI / 凭据管理器与 Brave / Opera 凭证库
        #[cfg(windows)]
        for target in [
            roaming
                .join("Microsoft")
                .join("Protect")
                .join("S-1-5-21-1000")
                .join("key"),
            roaming.join("Microsoft").join("Credentials").join("cred"),
            roaming.join("Microsoft").join("Vault").join("vault"),
            local
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Login Data"),
            roaming
                .join("Opera Software")
                .join("Opera Stable")
                .join("Login Data"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // 浏览器凭证库（Windows）：gcloud 的 Roaming 位置、Chromium 的 User Data 容器与 Firefox 的 Profiles 容器整体保护
        #[cfg(windows)]
        for target in [
            roaming.join("gcloud").join("credentials.db"),
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Local State"),
            local
                .join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Login Data"),
            local
                .join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Login Data"),
            roaming
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles")
                .join("abcd1234.default-release")
                .join("logins.json"),
            roaming
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles")
                .join("abcd1234.default-release")
                .join("key4.db"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // 浏览器凭证库（macOS）：Application Support 下的 Chrome / Edge / Firefox 容器与 Keychains 整体保护
        #[cfg(target_os = "macos")]
        for target in [
            roaming.join("Google").join("Chrome").join("Local State"),
            roaming
                .join("Google")
                .join("Chrome")
                .join("Default")
                .join("Login Data"),
            roaming
                .join("Microsoft Edge")
                .join("Default")
                .join("Login Data"),
            roaming
                .join("Firefox")
                .join("Profiles")
                .join("abcd1234.default-release")
                .join("logins.json"),
            home.join("Library")
                .join("Keychains")
                .join("login.keychain-db"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // 浏览器凭证库（Linux）：~/.config 下的 Chrome / Chromium / Edge 容器与 ~/.mozilla/firefox 整体保护
        #[cfg(target_os = "linux")]
        for target in [
            roaming
                .join("google-chrome")
                .join("Default")
                .join("Login Data"),
            roaming.join("chromium").join("Default").join("Login Data"),
            roaming
                .join("microsoft-edge")
                .join("Default")
                .join("Login Data"),
            home.join(".mozilla")
                .join("firefox")
                .join("abcd1234.default-release")
                .join("logins.json"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // 保护范围外的相邻路径不误伤：.config 下的普通应用配置可正常读写
        let target = home.join(".config").join("someapp").join("settings.json");
        assert!(!protected_path(&target, &protected));
        assert!(!protected_path(&target, &write_protected));

        // Firefox 的 profiles.ini 位于 Profiles 容器之外，不误伤
        #[cfg(windows)]
        {
            let target = roaming.join("Mozilla").join("Firefox").join("profiles.ini");
            assert!(!protected_path(&target, &protected));
            assert!(!protected_path(&target, &write_protected));
        }
        #[cfg(target_os = "macos")]
        {
            let target = roaming.join("Firefox").join("profiles.ini");
            assert!(!protected_path(&target, &protected));
            assert!(!protected_path(&target, &write_protected));
        }

        // 启动项与程序目录：允许读，但禁止写
        for target in [startup.join("evil.bat"), app_dir.join("version.dll")] {
            assert!(!protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // .gitconfig、Shell 启动脚本与 PowerShell Profile 目录（P5 扩围）：
        // 从仅防写升入全保护（读写搜全拦），两份清单都须命中
        for target in [
            home.join(".gitconfig"),
            home.join(".bashrc"),
            home.join(".zshrc"),
            ps_profile.join("Microsoft.PowerShell_profile.ps1"),
        ] {
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // Vivaldi 凭证库（P5 扩围）：与 Brave / Chrome 同级的 Chromium 容器
        #[cfg(windows)]
        {
            let target = local
                .join("Vivaldi")
                .join("User Data")
                .join("Default")
                .join("Login Data");
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }
        #[cfg(target_os = "macos")]
        {
            let target = roaming.join("Vivaldi").join("Default").join("Login Data");
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }
        #[cfg(target_os = "linux")]
        {
            let target = roaming.join("vivaldi").join("Default").join("Login Data");
            assert!(protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        // 普通项目目录与文档根目录自身可正常读写
        assert!(!protected_path(&project.join("main.rs"), &write_protected));
        assert!(!protected_path(
            &documents.join("notes.txt"),
            &write_protected
        ));

        // 便携 exe 裸放在桌面时，不误把整个桌面标成只读，仍保护 exe 自身与 everything/
        let loose_exe = desktop.join("muse-connector.exe");
        std::fs::write(&loose_exe, b"bin").unwrap();
        let loose_env = SensitiveRoots {
            current_exe: Some(loose_exe.clone()),
            ..env
        };
        let (_, loose_write_protected) = production_protection(&loose_env);
        assert!(!protected_path(
            &project.join("main.rs"),
            &loose_write_protected
        ));
        assert!(protected_path(&loose_exe, &loose_write_protected));
        assert!(protected_path(
            &desktop.join("everything/Everything.exe"),
            &loose_write_protected
        ));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn production_full_mode_exposes_unix_root_and_operates_via_handle() {
        use std::io::Read;

        let base = std::env::temp_dir().join(format!("muse-prod-full-{}", token::generate()));
        let profile_home = base.join("profile");
        let work_dir = base.join("work");
        std::fs::create_dir_all(&profile_home).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(work_dir.join("hello.txt"), b"hello mac").unwrap();

        let profile = RuntimeProfile {
            kind: ProfileKind::Production,
            home: profile_home,
            onboarding_qa: false,
        };
        let (runtime, error) = AccessRuntime::open(&profile);
        assert!(error.is_none());
        assert_eq!(runtime.local_disk_aliases(), vec!["root".to_owned()]);

        let wrong_disk = AccessPolicy {
            mode: ScopeMode::Full,
            disks: Some(["drive-c".into()].into()),
            search: GrantScope::AllLocal,
            read: GrantScope::AllLocal,
            write: GrantScope::AllLocal,
            ..Default::default()
        };
        assert!(runtime.validate(&wrong_disk).is_err());

        let policy = AccessPolicy {
            mode: ScopeMode::Full,
            disks: None,
            search: GrantScope::AllLocal,
            read: GrantScope::AllLocal,
            write: GrantScope::AllLocal,
            ..Default::default()
        };
        runtime.validate(&policy).unwrap();
        runtime.save(policy, false).unwrap();

        assert_eq!(
            runtime.agent_roots(Operation::Read),
            Some(BTreeMap::from([("root".to_owned(), PathBuf::from("/"))]))
        );

        let canonical_work = std::fs::canonicalize(&work_dir).unwrap();
        let rel_dir = canonical_work
            .strip_prefix("/")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let read_target = runtime
            .resolve_agent_file(Operation::Read, "root", &format!("{rel_dir}/hello.txt"))
            .unwrap();
        let mut content = String::new();
        super::super::handle::read(&read_target)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "hello mac");

        let write_target = runtime
            .resolve_agent_file(Operation::Write, "root", &format!("{rel_dir}/written.txt"))
            .unwrap();
        super::super::handle::write(&write_target, b"ok").unwrap();
        assert_eq!(std::fs::read(work_dir.join("written.txt")).unwrap(), b"ok");

        let mut listed = Vec::new();
        let dir_target = runtime
            .resolve_agent_file(Operation::Read, "root", &rel_dir)
            .unwrap();
        super::super::handle::list(&dir_target, |entry| listed.push(entry.name)).unwrap();
        assert!(listed.iter().any(|name| name == "hello.txt"));

        if let Some(desktop_dir) = dirs::desktop_dir()
            && reject_reparse_ancestors(&desktop_dir).is_ok()
            && std::fs::canonicalize(&desktop_dir).is_ok_and(|path| path.is_dir())
        {
            let desktop = runtime
                .agent_desktop()
                .expect("desktop should resolve under unix root in full mode");
            assert_eq!(desktop.root, "root");
            assert!(!desktop.path.is_empty());
        }

        let root_exclusions =
            runtime.search_exclusions_for(&BTreeMap::from([("root".into(), PathBuf::from("/"))]));
        #[cfg(target_os = "macos")]
        {
            assert!(root_exclusions.contains(&PathBuf::from("/System")));
            assert!(root_exclusions.contains(&PathBuf::from("/Library")));
            assert!(root_exclusions.contains(&PathBuf::from("/Applications")));
            assert!(root_exclusions.contains(&PathBuf::from("/dev")));
            if let Some(home) = dirs::home_dir() {
                assert!(root_exclusions.contains(&normalize_protected(home.join("Library"))));
            }
        }
        #[cfg(target_os = "linux")]
        {
            assert!(root_exclusions.contains(&PathBuf::from("/proc")));
            assert!(root_exclusions.contains(&PathBuf::from("/sys")));
        }

        let folder_exclusions = runtime
            .search_exclusions_for(&BTreeMap::from([("work".into(), canonical_work.clone())]));
        assert!(
            !folder_exclusions
                .iter()
                .any(|excluded| protected_path(&canonical_work, std::slice::from_ref(excluded)))
        );

        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_production_protection_guards_keychains_system_and_app_bundle() {
        let raw_root =
            std::env::temp_dir().join(format!("muse-macos-sensitive-{}", token::generate()));
        std::fs::create_dir_all(&raw_root).unwrap();
        let root = std::fs::canonicalize(&raw_root).unwrap();
        let home = root.join("Users/Alice");
        let desktop = home.join("Desktop");
        let keychains = home.join("Library/Keychains");
        let launch_agents = home.join("Library/LaunchAgents");
        let bundle = root.join("Apps/MuseLink.app");
        let exe = bundle.join("Contents/MacOS/muse-connector");
        let project = desktop.join("MyProject");
        for dir in [
            &desktop,
            &keychains,
            &launch_agents,
            exe.parent().unwrap(),
            &project,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(&exe, b"bin").unwrap();

        let env = SensitiveRoots {
            profile_home: home.join(".muse-connector"),
            user_home: Some(home.clone()),
            roaming_app_data: None,
            local_app_data: None,
            documents: Some(home.join("Documents")),
            desktop: Some(desktop.clone()),
            downloads: Some(home.join("Downloads")),
            program_data: None,
            system_root: None,
            program_files: Vec::new(),
            current_exe: Some(exe),
        };
        let (protected, write_protected) = production_protection(&env);

        assert!(protected_path(
            &keychains.join("login.keychain-db"),
            &protected
        ));
        assert!(protected_path(
            &keychains.join("login.keychain-db"),
            &write_protected
        ));

        // P5 扩围：Shell 启动脚本已升入全保护（与 Windows/Linux 口径一致），
        // 不再是「仅禁写」——旧断言随策略升级同步更新。
        assert!(protected_path(
            &home.join(".zprofile"),
            &protected
        ));
        assert!(protected_path(
            &home.join(".zprofile"),
            &write_protected
        ));

        for target in [
            PathBuf::from("/System/Library/CoreServices/Finder.app"),
            PathBuf::from("/Applications/Safari.app"),
            PathBuf::from("/Library/LaunchAgents/com.evil.agent.plist"),
            PathBuf::from("/Library/LaunchDaemons/com.evil.daemon.plist"),
            PathBuf::from("/private/etc/sudoers.d/evil"),
            launch_agents.join("com.evil.agent.plist"),
            bundle.join("Contents/Info.plist"),
        ] {
            assert!(!protected_path(&target, &protected));
            assert!(protected_path(&target, &write_protected));
        }

        assert!(!protected_path(&project.join("main.rs"), &protected));
        assert!(!protected_path(&project.join("main.rs"), &write_protected));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pending_secret_clears_on_first_use_and_subfolder_scopes_enforce_isolation() {
        let base = std::env::temp_dir().join(format!("muse-subscope-{}", token::generate()));
        let home = base.join("home");
        let work = base.join("workspace");
        let frontend = work.join("frontend");
        let nested = frontend.join("components");
        let secret_dir = work.join("secret");
        let outside = base.join("outside");
        for dir in [&home, &nested, &secret_dir, &outside] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(frontend.join("index.ts"), b"export const ok = 1;").unwrap();
        std::fs::write(secret_dir.join("key.txt"), b"top-secret").unwrap();

        let profile = RuntimeProfile {
            kind: crate::profile::ProfileKind::Development,
            home: home.clone(),
            onboarding_qa: false,
        };
        let (runtime, err) = AccessRuntime::open(&profile);
        assert!(err.is_none());
        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: BTreeMap::from([("workspace".into(), work.clone())]),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            folder_grants: None,
            disks: None,
        };
        runtime.save(policy, false).unwrap();

        // Root listing, lazy subfolder listing, and openable-folder guard
        let roots = runtime.list_authorized_roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].alias, "workspace");
        assert!(roots[0].has_children);
        let subs = runtime
            .list_authorized_subfolders("workspace", None)
            .unwrap();
        let names: Vec<_> = subs.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["frontend", "secret"]);
        assert!(subs[0].has_children);
        assert!(
            runtime
                .validate_openable_folder(frontend.to_str().unwrap(), &[])
                .is_ok()
        );
        assert!(
            runtime
                .validate_openable_folder(outside.to_str().unwrap(), &[])
                .is_err()
        );

        // Create a subfolder-scoped token and verify pending secret lifecycle
        let issued = runtime
            .create_agent_token(
                AgentTokenDraft {
                    note: "前端专用".into(),
                    scopes: AgentTokenScopes {
                        search: true,
                        read: true,
                        write: false,
                        exec: false,
                    },
                    roots: Some(BTreeSet::from(["workspace/frontend".into()])),
                },
                false,
                |_| {},
            )
            .unwrap();
        assert!(issued.token.has_pending_secret);
        assert_eq!(
            runtime
                .pending_agent_token_secret(&issued.token.id)
                .as_deref(),
            Some(issued.secret.as_str())
        );
        // Verify plaintext secret is NEVER persisted to disk
        let raw_store = std::fs::read_to_string(runtime.agent_tokens_path()).unwrap();
        assert!(!raw_store.contains(&issued.secret));

        // First real authentication clears the in-memory pending secret
        let bearer = format!("Bearer {}", issued.secret);
        let principal = runtime.authenticate_agent(Some(&bearer)).unwrap();
        assert!(
            runtime
                .pending_agent_token_secret(&issued.token.id)
                .is_none()
        );
        let views = runtime.agent_token_views(false);
        assert!(!views[0].has_pending_secret);

        // Subfolder scope enforces strict containment
        let scoped_roots = runtime
            .agent_roots_for(&principal, Operation::Read)
            .unwrap();
        assert!(scoped_roots.contains_key("workspace/frontend"));
        assert!(!scoped_roots.contains_key("workspace"));
        assert!(
            runtime
                .resolve_agent_file_for(
                    &principal,
                    Operation::Read,
                    "workspace/frontend",
                    "index.ts"
                )
                .is_ok()
        );
        assert!(
            runtime
                .resolve_agent_file_for(
                    &principal,
                    Operation::Read,
                    "workspace",
                    "frontend/index.ts"
                )
                .is_ok()
        );
        assert!(
            runtime
                .resolve_agent_file_for(&principal, Operation::Read, "workspace", "secret/key.txt")
                .is_err()
        );
        assert!(
            runtime
                .resolve_agent_file_for(
                    &principal,
                    Operation::Read,
                    "workspace",
                    "frontend/../secret/key.txt"
                )
                .is_err()
        );

        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn subfolder_scoped_token_search_stays_inside_its_subfolder() {
        // 回归：子目录受限令牌调用 /search 时只能命中其子目录内的文件名，
        // 不能枚举父根目录下其它子目录的文件名/路径（旧实现按根 alias 放行）。
        let base = std::env::temp_dir().join(format!("muse-subscope-search-{}", token::generate()));
        let home = base.join("home");
        let work = base.join("workspace");
        let frontend = work.join("frontend");
        let secret_dir = work.join("secret");
        for dir in [&home, &frontend, &secret_dir] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(frontend.join("index.ts"), b"export const ok = 1;").unwrap();
        std::fs::write(secret_dir.join("key.txt"), b"top-secret").unwrap();

        let profile = RuntimeProfile {
            kind: crate::profile::ProfileKind::Development,
            home: home.clone(),
            onboarding_qa: false,
        };
        let (runtime, err) = AccessRuntime::open(&profile);
        assert!(err.is_none());
        let policy = AccessPolicy {
            mode: ScopeMode::Folders,
            roots: BTreeMap::from([("workspace".into(), work.clone())]),
            search: GrantScope::Folders,
            read: GrantScope::Folders,
            write: GrantScope::Folders,
            folder_grants: None,
            disks: None,
        };
        runtime.save(policy, false).unwrap();

        let issued = runtime
            .create_agent_token(
                AgentTokenDraft {
                    note: "前端专用-搜索".into(),
                    scopes: AgentTokenScopes {
                        search: true,
                        read: true,
                        write: false,
                        exec: false,
                    },
                    roots: Some(BTreeSet::from(["workspace/frontend".into()])),
                },
                false,
                |_| {},
            )
            .unwrap();
        let header = format!("Bearer {}", issued.secret);

        let search_until_complete = |name: &str| {
            let runtime = runtime.clone();
            let header = header.clone();
            let name = name.to_owned();
            async move {
                let mut last = None;
                for _ in 0..50 {
                    let result = runtime
                        .clone()
                        .search_agent(
                            &header,
                            SearchRequest {
                                name: name.clone(),
                                refresh: true,
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap();
                    if result.complete {
                        return result;
                    }
                    last = Some(result);
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                last.unwrap()
            }
        };

        let inside = search_until_complete("index.ts").await;
        assert_eq!(inside.hits.len(), 1);
        assert_eq!(inside.hits[0].root, "workspace/frontend");
        assert_eq!(inside.hits[0].path, "index.ts");

        let outside = search_until_complete("key.txt").await;
        assert!(outside.hits.is_empty());

        let _ = std::fs::remove_dir_all(base);
    }
}
