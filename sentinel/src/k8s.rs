use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use tokio::time;

use crate::config::K8sConfig;

#[allow(clippy::all)]
pub mod cri {
    tonic::include_proto!("runtime.v1");
}

use cri::runtime_service_client::RuntimeServiceClient;
use cri::{ListContainersRequest, ListPodSandboxRequest};

const MAX_PID_CACHE_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Default)]
pub struct ContainerMeta {
    pub container_id: String,
    pub pod_name: String,
    pub pod_namespace: String,
    pub pod_image: String,
    pub pod_uid: String,
}

#[derive(Default)]
struct K8sInner {
    by_id: FxHashMap<String, Arc<ContainerMeta>>,
    /// O(1) lookup for 12-byte short container IDs; `None` marks an ambiguous prefix collision.
    short_index: FxHashMap<[u8; 12], Option<Arc<ContainerMeta>>>,
}

impl K8sInner {
    fn with_capacity(cap: usize) -> Self {
        let mut by_id = FxHashMap::default();
        by_id.reserve(cap * 2);
        let mut short_index = FxHashMap::default();
        short_index.reserve(cap);
        Self { by_id, short_index }
    }

    fn insert_entry(&mut self, clean_id: String, full_id: String, meta: Arc<ContainerMeta>) {
        if clean_id.len() >= 12 {
            let key: [u8; 12] = clean_id.as_bytes()[..12].try_into().unwrap();
            match self.short_index.entry(key) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(Some(Arc::clone(&meta)));
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    if let Some(existing) = o.get() {
                        if existing.container_id != meta.container_id {
                            // Two distinct containers share the same 12-char prefix: mark ambiguous.
                            *o.get_mut() = None;
                        } else {
                            *o.get_mut() = Some(Arc::clone(&meta));
                        }
                    }
                }
            }
        }
        let same = full_id == clean_id;
        self.by_id.insert(clean_id, Arc::clone(&meta));
        if !same && !full_id.is_empty() {
            self.by_id.insert(full_id, meta);
        }
    }
}

struct PidCacheEntry {
    cri_gen: u64,
    container_id: Option<Arc<str>>,
    resolved: Option<Arc<ContainerMeta>>,
}

#[derive(Clone)]
pub struct K8sMetadataCache {
    inner: Arc<RwLock<K8sInner>>,
    cri_gen: Arc<AtomicU64>,
    pid_cache: Arc<RwLock<FxHashMap<u32, PidCacheEntry>>>,
    config: K8sConfig,
}

impl K8sMetadataCache {
    pub fn new(config: K8sConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(K8sInner::default())),
            cri_gen: Arc::new(AtomicU64::new(1)),
            pid_cache: Arc::new(RwLock::new(FxHashMap::default())),
            config,
        }
    }

    pub fn lookup_by_pid(&self, pid: u32) -> Option<ContainerMeta> {
        self.lookup_arc_by_pid(pid).map(|m| (*m).clone())
    }

    /// Zero-copy cached PID → container metadata lookup.
    ///
    /// Reads `/proc/<pid>/cgroup` at most once per PID (invalidated on fork/exec/exit) and
    /// caches the resolved `Arc<ContainerMeta>` stamped with `cri_gen` so repeated lookups
    /// perform zero allocations even for containers not yet indexed by CRI.
    pub fn lookup_arc_by_pid(&self, pid: u32) -> Option<Arc<ContainerMeta>> {
        let cur_gen = self.cri_gen.load(Ordering::Acquire);
        let stale_cid: Option<Arc<str>> = {
            let guard = self.pid_cache.read();
            if let Some(entry) = guard.get(&pid) {
                let cid = entry.container_id.as_ref()?;
                if entry.cri_gen == cur_gen {
                    return entry.resolved.clone();
                }
                Some(Arc::clone(cid))
            } else {
                None
            }
        };

        if let Some(cid) = stale_cid {
            let resolved = self.resolve_container_id(&cid);
            if let Some(entry) = self.pid_cache.write().get_mut(&pid) {
                if entry.container_id.as_deref() == Some(cid.as_ref()) {
                    entry.cri_gen = cur_gen;
                    entry.resolved = Some(Arc::clone(&resolved));
                }
            }
            return Some(resolved);
        }

        let container_id: Option<Arc<str>> = container_id_from_pid(pid).map(Arc::from);
        let resolved = container_id
            .as_deref()
            .map(|cid| self.resolve_container_id(cid));

        let mut cache = self.pid_cache.write();
        if cache.len() >= MAX_PID_CACHE_ENTRIES {
            cache.retain(|_, v| v.container_id.is_some());
            if cache.len() >= MAX_PID_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(
            pid,
            PidCacheEntry {
                cri_gen: cur_gen,
                container_id,
                resolved: resolved.clone(),
            },
        );
        resolved
    }

    #[inline]
    fn resolve_container_id(&self, cid: &str) -> Arc<ContainerMeta> {
        if let Some(meta) = self.lookup_arc_by_container_id(cid) {
            return meta;
        }
        Arc::new(ContainerMeta {
            container_id: cid.to_owned(),
            ..ContainerMeta::default()
        })
    }

    /// Evict a cached PID mapping on process exit, fork (PID reuse), or exec (cgroup move).
    pub fn evict_pid(&self, pid: u32) {
        self.pid_cache.write().remove(&pid);
    }

    pub fn lookup_by_container_id(&self, container_id: &str) -> Option<ContainerMeta> {
        self.lookup_arc_by_container_id(container_id)
            .map(|m| (*m).clone())
    }

    pub fn lookup_arc_by_container_id(&self, container_id: &str) -> Option<Arc<ContainerMeta>> {
        let guard = self.inner.read();
        if let Some(meta) = guard.by_id.get(container_id) {
            return Some(Arc::clone(meta));
        }

        // Short container ID fallback (12..64 chars), rejecting ambiguous prefix collisions.
        if container_id.len() >= 12 && container_id.len() < 64 {
            let key: [u8; 12] = container_id.as_bytes()[..12].try_into().unwrap();
            match guard.short_index.get(&key) {
                None => return None,
                Some(Some(meta)) => {
                    if meta.container_id.starts_with(container_id) {
                        return Some(Arc::clone(meta));
                    }
                    return None;
                }
                Some(None) => {
                    // 12-char prefix collided; if caller supplied a longer prefix, check uniqueness.
                    if container_id.len() == 12 {
                        return None;
                    }
                    let mut unique: Option<Arc<ContainerMeta>> = None;
                    for meta in guard.by_id.values() {
                        if meta.container_id.starts_with(container_id) {
                            match &unique {
                                None => unique = Some(Arc::clone(meta)),
                                Some(prev) if prev.container_id != meta.container_id => {
                                    return None;
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    return unique;
                }
            }
        }
        None
    }

    /// Insert metadata directly (useful for testing or static seeding).
    pub fn insert_meta(&self, mut meta: ContainerMeta) {
        let full_id = meta.container_id.clone();
        let clean_id = strip_runtime_prefix(&full_id).to_owned();
        meta.container_id = clean_id.clone();
        let arc = Arc::new(meta);
        self.inner.write().insert_entry(clean_id, full_id, arc);
        self.cri_gen.fetch_add(1, Ordering::Release);
    }

    pub async fn refresh_loop(self: Arc<Self>) {
        let ttl = Duration::from_secs(self.config.cache_ttl_secs.max(5));
        let mut client: Option<RuntimeServiceClient<tonic::transport::Channel>> = None;
        loop {
            if client.is_none() {
                match connect_cri(&self.config.cri_socket).await {
                    Ok(c) => client = Some(c),
                    Err(e) => {
                        log::warn!("CRI metadata connect failed: {e:#}");
                        time::sleep(ttl).await;
                        continue;
                    }
                }
            }
            if let Some(ref mut c) = client {
                if let Err(e) = self.refresh_with_client(c).await {
                    log::warn!("CRI metadata refresh failed: {e:#}");
                    client = None;
                }
            }
            time::sleep(ttl).await;
        }
    }

    async fn refresh_with_client(
        &self,
        client: &mut RuntimeServiceClient<tonic::transport::Channel>,
    ) -> anyhow::Result<()> {
        let sandboxes = client
            .list_pod_sandbox(ListPodSandboxRequest::default())
            .await?
            .into_inner()
            .items;

        let mut sandbox_meta = FxHashMap::default();
        sandbox_meta.reserve(sandboxes.len());
        for sb in sandboxes {
            if let Some(meta) = sb.metadata {
                sandbox_meta.insert(sb.id, (meta.name, meta.namespace, meta.uid));
            }
        }

        let containers = client
            .list_containers(ListContainersRequest::default())
            .await?
            .into_inner()
            .containers;

        let mut next = K8sInner::with_capacity(containers.len());
        for c in containers {
            let full_id = c.id;
            let short_id = strip_runtime_prefix(&full_id).to_string();
            let (pod_name, pod_namespace, pod_uid) = sandbox_meta
                .get(&c.pod_sandbox_id)
                .cloned()
                .unwrap_or_default();
            let image = c
                .image
                .map(|img| img.image)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| c.image_ref.clone());

            let meta = Arc::new(ContainerMeta {
                container_id: short_id.clone(),
                pod_name,
                pod_namespace,
                pod_image: image,
                pod_uid,
            });
            next.insert_entry(short_id, full_id, meta);
        }

        let count = next.by_id.len();
        *self.inner.write() = next;
        self.cri_gen.fetch_add(1, Ordering::Release);
        log::debug!("CRI cache refreshed ({count} entries)");
        Ok(())
    }
}

#[inline]
fn strip_runtime_prefix(id: &str) -> &str {
    id.strip_prefix("containerd://")
        .or_else(|| id.strip_prefix("cri-o://"))
        .or_else(|| id.strip_prefix("docker://"))
        .unwrap_or(id)
}

pub fn container_id_from_pid(pid: u32) -> Option<String> {
    let cgroup_path = format!("/proc/{pid}/cgroup");
    let contents = std::fs::read_to_string(&cgroup_path).ok()?;
    container_id_from_cgroup(&contents)
}

/// Single-pass zero-allocation reverse-segment scanner extracting a container ID from
/// `/proc/<pid>/cgroup` data.
///
/// Supports systemd & cgroupfs drivers for containerd (`cri-containerd-<hex>`), CRI-O
/// (`crio-<hex>`), Docker (`docker-<hex>` or `/docker/<hex>`), Podman (`libpod-<hex>`),
/// and bare 64-hex cgroup/scope segments (`/<64-hex>.scope` or `/kubepods/.../<64-hex>`).
pub fn container_id_str_from_cgroup(cgroup_data: &str) -> Option<&str> {
    let mut rem = cgroup_data.as_bytes();
    while !rem.is_empty() {
        let (mut line, rest) = match memchr::memchr(b'\n', rem) {
            Some(nl) => (&rem[..nl], &rem[nl + 1..]),
            None => (rem, &[][..]),
        };
        rem = rest;
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        if line.len() < 27 {
            continue;
        }

        // Format is `hierarchy-ID:controller-list:cgroup-path`; locate the 2nd colon inline.
        let mut path_start = 0usize;
        let mut colons = 0u8;
        for (idx, &b) in line.iter().enumerate() {
            if b == b':' {
                colons += 1;
                if colons == 2 {
                    path_start = idx + 1;
                    break;
                }
            }
        }

        let mut end = line.len();
        while end.saturating_sub(path_start) >= 27 {
            let seg_start = match memchr::memrchr(b'/', &line[path_start..end]) {
                Some(rel) => path_start + rel + 1,
                None => path_start,
            };
            if let Some(id) = parse_cgroup_segment(&line[seg_start..end]) {
                return Some(id);
            }
            if seg_start <= path_start {
                break;
            }
            end = seg_start - 1;
        }
    }
    None
}

#[inline]
fn parse_cgroup_segment(seg: &[u8]) -> Option<&str> {
    // Strip trailing `.scope` if present.
    let core = seg.strip_suffix(b".scope").unwrap_or(seg);
    let len = core.len();

    // Valid segment lengths: `cri-containerd-` (15) + 12..=64 => 27..=79;
    // `crio-` (5) + 64 => 69; `docker-`/`libpod-` (7) + 64 => 71; bare 64-hex => 64.
    if !(27..=79).contains(&len) {
        return None;
    }

    let rest = match (len, core[0]) {
        (69, b'c') if core.starts_with(b"crio-") => &core[5..],
        (71, b'd') if core.starts_with(b"docker-") => &core[7..],
        (71, b'l') if core.starts_with(b"libpod-") => &core[7..],
        (27..=79, b'c') if core.starts_with(b"cri-containerd-") => &core[15..],
        (64, _) => core,
        _ => return None,
    };

    if all_lower_hex(rest) {
        // SAFETY: `all_lower_hex` guarantees strictly ASCII `[0-9a-f]`.
        Some(unsafe { std::str::from_utf8_unchecked(rest) })
    } else {
        None
    }
}

#[inline]
fn is_lower_hex_byte(b: u8) -> bool {
    b.wrapping_sub(b'0') < 10 || b.wrapping_sub(b'a') < 6
}

#[inline]
fn all_lower_hex_64(bytes: &[u8; 64]) -> bool {
    let mut ok = true;
    for &b in bytes {
        ok &= is_lower_hex_byte(b);
    }
    ok
}

#[inline]
fn all_lower_hex(bytes: &[u8]) -> bool {
    if let Ok(arr) = <&[u8; 64]>::try_from(bytes) {
        return all_lower_hex_64(arr);
    }
    let mut ok = true;
    for &b in bytes {
        ok &= is_lower_hex_byte(b);
    }
    ok
}

pub fn container_id_from_cgroup(cgroup_data: &str) -> Option<String> {
    container_id_str_from_cgroup(cgroup_data).map(str::to_string)
}

#[cfg(unix)]
async fn connect_cri(
    socket_path: &str,
) -> anyhow::Result<RuntimeServiceClient<tonic::transport::Channel>> {
    use std::path::PathBuf;

    use hyper::Uri;
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    if !Path::new(socket_path).exists() {
        anyhow::bail!("CRI socket not found: {socket_path}");
    }

    let path = PathBuf::from(socket_path);
    let channel = Endpoint::try_from("http://127.0.0.1")?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .connect_with_connector(service_fn(move |_uri: Uri| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .context("connect CRI unix socket")?;

    Ok(RuntimeServiceClient::new(channel))
}

#[cfg(not(unix))]
async fn connect_cri(
    _socket_path: &str,
) -> anyhow::Result<RuntimeServiceClient<tonic::transport::Channel>> {
    anyhow::bail!("CRI socket support requires a Unix platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX64: &str = "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456";

    #[test]
    fn parses_containerd_cgroup() {
        let data = format!(
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice/cri-containerd-{HEX64}.scope\n"
        );
        let id = container_id_from_cgroup(&data).expect("id");
        assert_eq!(id, HEX64);
    }

    #[test]
    fn parses_short_containerd_id() {
        let data = "0::/kubepods.slice/cri-containerd-a1b2c3d4e5f6.scope\n";
        let id = container_id_from_cgroup(data).expect("short id");
        assert_eq!(id, "a1b2c3d4e5f6");
    }

    #[test]
    fn parses_crio_docker_podman_and_cgroupfs() {
        let crio = format!("12:memory:/crio-{HEX64}\n");
        assert_eq!(container_id_from_cgroup(&crio).as_deref(), Some(HEX64));

        let docker_systemd = format!("0::/system.slice/docker-{HEX64}.scope\n");
        assert_eq!(
            container_id_from_cgroup(&docker_systemd).as_deref(),
            Some(HEX64)
        );

        let docker_cgroupfs = format!("11:pids:/docker/{HEX64}\n");
        assert_eq!(
            container_id_from_cgroup(&docker_cgroupfs).as_deref(),
            Some(HEX64)
        );

        let kubepods_cgroupfs = format!("0::/kubepods/burstable/pod1234/{HEX64}\n");
        assert_eq!(
            container_id_from_cgroup(&kubepods_cgroupfs).as_deref(),
            Some(HEX64)
        );

        let podman = format!("0::/user.slice/libpod-{HEX64}.scope\n");
        assert_eq!(container_id_from_cgroup(&podman).as_deref(), Some(HEX64));

        let nested_scope = format!("0::/parent.scope/{HEX64}.scope\n");
        assert_eq!(
            container_id_from_cgroup(&nested_scope).as_deref(),
            Some(HEX64)
        );

        // Bare 64-hex starting with 'c' must not collide with `cri-containerd-` dispatch
        let hex64_c = "c1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456";
        assert_eq!(
            container_id_from_cgroup(&format!("0::/docker/{hex64_c}\n")).as_deref(),
            Some(hex64_c)
        );
    }

    #[test]
    fn rejects_host_and_malformed_cgroups() {
        assert_eq!(
            container_id_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
            None
        );
        // Trailing non-hex garbage must not match
        assert_eq!(
            container_id_from_cgroup("0::/kubepods.slice/cri-containerd-a1b2c3d4e5f6_bad.scope\n"),
            None
        );
        // 65 hex chars must not be silently truncated to 64
        let hex65 = format!("{HEX64}a");
        assert_eq!(
            container_id_from_cgroup(&format!("0::/docker/{hex65}\n")),
            None
        );
    }

    #[test]
    fn short_prefix_collision_returns_none_and_disambiguates_longer_prefix() {
        let cache = K8sMetadataCache::new(K8sConfig::default());
        let id_a = "deadbeef1234aaaa000000000000000000000000000000000000000000000001";
        let id_b = "deadbeef1234bbbb000000000000000000000000000000000000000000000002";
        cache.insert_meta(ContainerMeta {
            container_id: format!("containerd://{id_a}"),
            pod_name: "pod-a".into(),
            ..ContainerMeta::default()
        });
        // Unique 12-char prefix resolves cleanly
        assert_eq!(
            cache
                .lookup_by_container_id("deadbeef1234")
                .map(|m| m.pod_name),
            Some("pod-a".into())
        );
        // Insert colliding 12-char prefix -> ambiguous 12-char lookup must return None
        cache.insert_meta(ContainerMeta {
            container_id: id_b.into(),
            pod_name: "pod-b".into(),
            ..ContainerMeta::default()
        });
        assert!(cache.lookup_by_container_id("deadbeef1234").is_none());
        // Longer unambiguous prefix still resolves cleanly
        assert_eq!(
            cache
                .lookup_by_container_id("deadbeef1234bbbb")
                .map(|m| m.pod_name),
            Some("pod-b".into())
        );
    }

    #[test]
    fn pid_cache_reuses_arc_for_non_cri_container_and_refreshes_on_cri_update() {
        let cache = K8sMetadataCache::new(K8sConfig::default());
        let cid: Arc<str> = Arc::from(HEX64);
        let fallback = cache.resolve_container_id(&cid);
        let gen = cache.cri_gen.load(Ordering::Acquire);
        cache.pid_cache.write().insert(
            4242,
            PidCacheEntry {
                cri_gen: gen,
                container_id: Some(cid),
                resolved: Some(fallback),
            },
        );
        let a = cache.lookup_arc_by_pid(4242).expect("cached a");
        let b = cache.lookup_arc_by_pid(4242).expect("cached b");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.pod_name.is_empty());

        // When CRI refreshes with metadata, `cri_gen` advances and PID lookup picks it up.
        cache.insert_meta(ContainerMeta {
            container_id: HEX64.into(),
            pod_name: "web-0".into(),
            pod_namespace: "prod".into(),
            ..ContainerMeta::default()
        });
        let c = cache.lookup_arc_by_pid(4242).expect("refreshed c");
        assert_eq!(c.pod_name, "web-0");
        assert!(!Arc::ptr_eq(&a, &c));
    }
}
