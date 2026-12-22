//! ADR 0049 §2: bounded, data-only, symlink-safe engine kernel-cache observer.
//!
//! - Resolves approved kernel-cache roots strictly from the launch's effective
//!   environment (`TORCH_EXTENSIONS_DIR`, `FLASHINFER_WORKSPACE_BASE`,
//!   `TORCHINDUCTOR_CACHE_DIR`, `TRITON_CACHE_DIR`) — never scans `$HOME`,
//!   never imports Python, never follows symlinks outside approved roots, and
//!   never deletes files or clears locks.
//! - Enforces ADR 0049 §2 scan bounds: at most 50,000 entries, 8 MiB metadata
//!   budget, and 2 s wall time per observation. Overflow/unreadability reports
//!   `Partial` or `Unavailable` and clears `outputs_expected` to `None`.
//! - Parses `build.ninja` compile targets (skipping `phony` rules) to report
//!   `outputs_expected` scoped to one frozen `graph_identity` (SHA-256 of
//!   `build.ninja`), and separates baseline `outputs_reused` from
//!   `outputs_completed` (new this start).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use keystone_domain::kernel_build::{
    BuildUnitKind, CachePollSample, CacheReuseStatus, ObservationStatus,
    CACHE_SCAN_MAX_DURATION_MS, CACHE_SCAN_MAX_ENTRIES, CACHE_SCAN_MAX_METADATA_BYTES,
};
use sha2::{Digest, Sha256};

/// Maximum bytes read from a single `build.ninja` file (2 MiB).
const MAX_NINJA_BYTES: usize = 2 * 1024 * 1024;

/// Approved engine cache environment keys (data-only locator, ADR 0049 §2).
const APPROVED_CACHE_ENV_KEYS: &[&str] = &[
    "TORCH_EXTENSIONS_DIR",
    "FLASHINFER_WORKSPACE_BASE",
    "TORCHINDUCTOR_CACHE_DIR",
    "TRITON_CACHE_DIR",
];

/// Extract approved, absolute kernel-cache roots from a launch's effective
/// environment without scanning `$HOME` or importing engine Python modules.
pub fn approved_cache_roots(env: &BTreeMap<String, String>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = BTreeSet::new();
    for key in APPROVED_CACHE_ENV_KEYS {
        if let Some(raw) = env.get(*key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let path = PathBuf::from(trimmed);
            if path.is_absolute() && seen.insert(path.clone()) {
                roots.push(path);
            }
        }
    }
    roots
}

/// Stateful per-launch bounded cache observer that baselines existing files at
/// spawn time to separate reused outputs from outputs completed during this
/// start attempt.
#[derive(Debug, Clone)]
pub struct BuildCacheObserver {
    roots: Vec<PathBuf>,
    baseline_outputs: BTreeSet<PathBuf>,
    baseline_bytes: u64,
    baseline_reusable: bool,
    max_entries: usize,
    max_metadata_bytes: usize,
    max_duration: Duration,
}

impl BuildCacheObserver {
    /// Construct a new observer for `roots` and record its launch baseline.
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self::with_bounds(
            roots,
            CACHE_SCAN_MAX_ENTRIES,
            CACHE_SCAN_MAX_METADATA_BYTES,
            Duration::from_millis(CACHE_SCAN_MAX_DURATION_MS),
        )
    }

    pub fn with_bounds(
        roots: Vec<PathBuf>,
        max_entries: usize,
        max_metadata_bytes: usize,
        max_duration: Duration,
    ) -> Self {
        let mut obs = Self {
            roots,
            baseline_outputs: BTreeSet::new(),
            baseline_bytes: 0,
            baseline_reusable: false,
            max_entries,
            max_metadata_bytes,
            max_duration,
        };
        if !obs.roots.is_empty() {
            let snap = obs.walk_all();
            if snap.status == ObservationStatus::Available {
                obs.baseline_outputs = snap.completed_files;
                obs.baseline_bytes = snap.total_bytes;
                obs.baseline_reusable = !obs.baseline_outputs.is_empty();
            }
        }
        obs
    }

    /// Perform one bounded cache observation (intended to run on the blocking
    /// pool at most once every 5 s).
    pub fn observe(&self) -> CachePollSample {
        if self.roots.is_empty() {
            return CachePollSample {
                status: Some(ObservationStatus::Unavailable),
                cache_reuse: CacheReuseStatus::Unavailable,
                ..Default::default()
            };
        }
        let snap = self.walk_all();
        if snap.status == ObservationStatus::Unavailable {
            return CachePollSample {
                status: Some(ObservationStatus::Unavailable),
                cache_reuse: CacheReuseStatus::Unavailable,
                ..Default::default()
            };
        }
        // ADR 0049 §2: overflow/partial scan reports Partial and NEVER claims
        // an expected total or newly completed progress from truncated walks.
        if snap.status == ObservationStatus::Partial {
            return CachePollSample {
                status: Some(ObservationStatus::Partial),
                outputs_completed: None,
                outputs_reused: None,
                outputs_expected: None,
                graph_identity: None,
                unit_kind: None,
                cache_bytes: Some(snap.total_bytes),
                cache_delta_bytes: Some(
                    i64::try_from(snap.total_bytes)
                        .unwrap_or(i64::MAX)
                        .saturating_sub(i64::try_from(self.baseline_bytes).unwrap_or(i64::MAX)),
                ),
                cache_reuse: if snap.writable {
                    CacheReuseStatus::Unverified
                } else {
                    CacheReuseStatus::Unavailable
                },
            };
        }

        let cache_delta_bytes = i64::try_from(snap.total_bytes)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(self.baseline_bytes).unwrap_or(i64::MAX));
        let cache_reuse = if !snap.writable {
            CacheReuseStatus::Unavailable
        } else if self.baseline_reusable {
            CacheReuseStatus::Verified
        } else {
            CacheReuseStatus::Unverified
        };

        // If a complete `build.ninja` graph is active, scope both completed
        // and expected counts strictly to that frozen graph identity.
        if let Some(graph) = snap.ninja_graph {
            let mut completed_this_start = 0_u64;
            let mut reused = 0_u64;
            for target in &graph.targets {
                let is_done = snap.completed_files.contains(target)
                    || std::fs::symlink_metadata(target)
                        .is_ok_and(|m| m.file_type().is_file() && m.len() > 0);
                if is_done {
                    if self.baseline_outputs.contains(target) {
                        reused += 1;
                    } else {
                        completed_this_start += 1;
                    }
                }
            }
            return CachePollSample {
                status: Some(ObservationStatus::Available),
                outputs_completed: Some(completed_this_start),
                outputs_reused: Some(reused),
                outputs_expected: Some(graph.targets.len() as u64),
                graph_identity: Some(graph.identity),
                unit_kind: Some(BuildUnitKind::CompileTarget),
                cache_bytes: Some(snap.total_bytes),
                cache_delta_bytes: Some(cache_delta_bytes),
                cache_reuse,
            };
        }

        // Otherwise count distinct recognized outputs (never conflating `.o`
        // and `.so` as the same unit: prefer linked extensions if present,
        // else cubins, else object files).
        let (unit_kind, active_set) = if !snap.linked_extensions.is_empty() {
            (BuildUnitKind::LinkedExtension, &snap.linked_extensions)
        } else if !snap.cubins.is_empty() {
            (BuildUnitKind::Cubin, &snap.cubins)
        } else {
            (BuildUnitKind::Object, &snap.objects)
        };
        let mut completed_this_start = 0_u64;
        let mut reused = 0_u64;
        for path in active_set {
            if self.baseline_outputs.contains(path) {
                reused += 1;
            } else {
                completed_this_start += 1;
            }
        }
        CachePollSample {
            status: Some(ObservationStatus::Available),
            outputs_completed: Some(completed_this_start),
            outputs_reused: Some(reused),
            outputs_expected: None,
            graph_identity: None,
            unit_kind: Some(unit_kind),
            cache_bytes: Some(snap.total_bytes),
            cache_delta_bytes: Some(cache_delta_bytes),
            cache_reuse,
        }
    }

    fn walk_all(&self) -> WalkSnapshot {
        let started = Instant::now();
        let mut snap = WalkSnapshot {
            status: ObservationStatus::Available,
            writable: false,
            total_bytes: 0,
            completed_files: BTreeSet::new(),
            linked_extensions: BTreeSet::new(),
            cubins: BTreeSet::new(),
            objects: BTreeSet::new(),
            ninja_graph: None,
        };
        let mut entries_seen = 0_usize;
        let mut metadata_bytes = 0_usize;
        let mut any_readable_root = false;

        for root in &self.roots {
            let Ok(meta) = std::fs::symlink_metadata(root) else {
                continue;
            };
            // Never follow a symlink root.
            if !meta.file_type().is_dir() {
                continue;
            }
            any_readable_root = true;
            if is_writable_dir(root) {
                snap.writable = true;
            }
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if started.elapsed() > self.max_duration {
                    snap.status = ObservationStatus::Partial;
                    return snap;
                }
                let Ok(read_dir) = std::fs::read_dir(&dir) else {
                    snap.status = ObservationStatus::Partial;
                    continue;
                };
                for entry in read_dir {
                    entries_seen += 1;
                    if entries_seen > self.max_entries || started.elapsed() > self.max_duration {
                        snap.status = ObservationStatus::Partial;
                        return snap;
                    }
                    let Ok(entry) = entry else {
                        snap.status = ObservationStatus::Partial;
                        continue;
                    };
                    let path = entry.path();
                    metadata_bytes += path.as_os_str().len() + 64;
                    if metadata_bytes > self.max_metadata_bytes {
                        snap.status = ObservationStatus::Partial;
                        return snap;
                    }
                    let Ok(meta) = std::fs::symlink_metadata(&path) else {
                        continue;
                    };
                    // ADR 0049 §2: never follow symlinks outside approved roots.
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if meta.file_type().is_dir() {
                        stack.push(path);
                        continue;
                    }
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let len = meta.len();
                    snap.total_bytes = snap.total_bytes.saturating_add(len);
                    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    // Exclude lock files, temporary files, and empty incomplete outputs.
                    if file_name == "lock"
                        || file_name.ends_with(".lock")
                        || file_name.ends_with(".tmp")
                        || file_name.starts_with('.')
                        || len == 0
                    {
                        continue;
                    }
                    if file_name == "build.ninja" {
                        if let Some(graph) =
                            parse_build_ninja(&path, &mut metadata_bytes, self.max_metadata_bytes)
                        {
                            // Prefer the most recently modified build.ninja graph.
                            let replace = snap
                                .ninja_graph
                                .as_ref()
                                .is_none_or(|prev| graph.mtime >= prev.mtime);
                            if replace {
                                snap.ninja_graph = Some(graph);
                            }
                        }
                        continue;
                    }
                    if file_name.ends_with(".so") {
                        // Linked extension counts only when unlocked (`<dir>/lock` absent).
                        let unlocked = path
                            .parent()
                            .is_none_or(|p| std::fs::symlink_metadata(p.join("lock")).is_err());
                        if unlocked {
                            snap.linked_extensions.insert(path.clone());
                            snap.completed_files.insert(path);
                        }
                    } else if file_name.ends_with(".cubin") || file_name.ends_with(".fatbin") {
                        snap.cubins.insert(path.clone());
                        snap.completed_files.insert(path);
                    } else if file_name.ends_with(".o") {
                        snap.objects.insert(path.clone());
                        snap.completed_files.insert(path);
                    }
                }
            }
        }
        if !any_readable_root {
            snap.status = ObservationStatus::Unavailable;
        }
        snap
    }
}

struct WalkSnapshot {
    status: ObservationStatus,
    writable: bool,
    total_bytes: u64,
    completed_files: BTreeSet<PathBuf>,
    linked_extensions: BTreeSet<PathBuf>,
    cubins: BTreeSet<PathBuf>,
    objects: BTreeSet<PathBuf>,
    ninja_graph: Option<NinjaGraph>,
}

struct NinjaGraph {
    identity: String,
    targets: BTreeSet<PathBuf>,
    mtime: Option<std::time::SystemTime>,
}

fn is_writable_dir(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_dir() {
        return false;
    }
    nix::unistd::access(path, nix::unistd::AccessFlags::W_OK).is_ok()
}

/// Parse explicit compile targets from a bounded `build.ninja` file.
/// `.ninja_log` is NEVER used as a denominator (ADR 0049 §2).
fn parse_build_ninja(
    ninja_path: &Path,
    metadata_bytes: &mut usize,
    max_metadata_bytes: usize,
) -> Option<NinjaGraph> {
    let dir = ninja_path.parent()?;
    let meta = std::fs::symlink_metadata(ninja_path).ok()?;
    let mtime = meta.modified().ok();
    let file = std::fs::File::open(ninja_path).ok()?;
    let mut bytes = Vec::new();
    file.take((MAX_NINJA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_NINJA_BYTES {
        return None;
    }
    *metadata_bytes = metadata_bytes.saturating_add(bytes.len());
    if *metadata_bytes > max_metadata_bytes {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(ninja_path.as_os_str().as_encoded_bytes());
    hasher.update(b"\0");
    hasher.update(&bytes);
    let identity = hex::encode(hasher.finalize());

    let mut targets = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("build ") else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once(':') else {
            continue;
        };
        let rule = rhs.split_whitespace().next().unwrap_or("");
        if rule.is_empty() || rule == "phony" {
            continue;
        }
        // Implicit outputs after `|` are excluded from explicit target count.
        let explicit_lhs = lhs.split('|').next().unwrap_or("");
        for raw_target in explicit_lhs.split_whitespace() {
            // Skip ninja variables we cannot expand data-only.
            if raw_target.contains('$') {
                continue;
            }
            // Only count recognizable compile/link build artifacts (skip `.so` if `.o` targets
            // exist? No — a build.ninja statement's targets are its declared graph nodes;
            // we skip `.d` depfiles).
            if raw_target.ends_with(".d") || raw_target.ends_with(".lock") {
                continue;
            }
            let target_path = if Path::new(raw_target).is_absolute() {
                PathBuf::from(raw_target)
            } else {
                dir.join(raw_target)
            };
            // Ensure target stays inside the approved ninja directory.
            if target_path.starts_with(dir) {
                targets.insert(target_path);
            }
        }
    }
    if targets.is_empty() {
        return None;
    }
    Some(NinjaGraph {
        identity,
        targets,
        mtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // T55 (ADR 0049 §2): build.ninja supplies a scoped expected denominator,
    // baseline files count as reused (not completed_this_start), and new outputs
    // advance outputs_completed.
    #[test]
    fn build_ninja_graph_separates_reused_from_completed_this_start() {
        let dir = tempfile::tempdir().unwrap();
        let ext = dir.path().join("flash_ext");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(
            ext.join("build.ninja"),
            "rule compile\n  command = nvcc $in -o $out\n\
             build a.o: compile a.cu\n\
             build b.o: compile b.cu\n\
             build c.o: compile c.cu\n\
             build all: phony a.o b.o c.o\n",
        )
        .unwrap();
        // Pre-existing completed output `a.o` before start -> reused.
        std::fs::write(ext.join("a.o"), "OBJ_A").unwrap();
        let observer = BuildCacheObserver::new(vec![dir.path().to_path_buf()]);
        let initial = observer.observe();
        assert_eq!(initial.status, Some(ObservationStatus::Available));
        assert_eq!(initial.outputs_reused, Some(1));
        assert_eq!(initial.outputs_completed, Some(0));
        assert_eq!(initial.outputs_expected, Some(3));
        assert_eq!(initial.unit_kind, Some(BuildUnitKind::CompileTarget));
        assert_eq!(initial.cache_reuse, CacheReuseStatus::Verified);

        // Compile finishes `b.o` during this start.
        std::fs::write(ext.join("b.o"), "OBJ_B_DATA").unwrap();
        let after = observer.observe();
        assert_eq!(after.outputs_reused, Some(1));
        assert_eq!(after.outputs_completed, Some(1));
        assert_eq!(after.outputs_expected, Some(3));
        assert!(after.cache_delta_bytes.unwrap() > 0);
    }

    // T55 (ADR 0049 §2): symlink escape is ignored and entry-bound overflow
    // reports Partial with null outputs_expected / outputs_completed.
    #[test]
    fn symlinks_are_not_followed_and_overflow_degrades_to_partial() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.o"), "OUTSIDE").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        let observer = BuildCacheObserver::new(vec![dir.path().to_path_buf()]);
        let sample = observer.observe();
        assert_eq!(sample.outputs_completed, Some(0));
        assert_eq!(sample.outputs_expected, None);

        // Overflow max_entries = 2.
        for i in 0..5 {
            std::fs::write(dir.path().join(format!("u{i}.o")), "OBJ").unwrap();
        }
        let tight = BuildCacheObserver::with_bounds(
            vec![dir.path().to_path_buf()],
            2,
            CACHE_SCAN_MAX_METADATA_BYTES,
            Duration::from_secs(2),
        );
        let partial = tight.observe();
        assert_eq!(partial.status, Some(ObservationStatus::Partial));
        assert_eq!(partial.outputs_expected, None);
        assert_eq!(partial.outputs_completed, None);
    }
}
