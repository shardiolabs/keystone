//! Container CPU quota observation: Linux cgroup v2 `cpu.max` and
//! `cpuset.cpus.effective`, used to bound `llama-server` CPU thread pools inside
//! quota-limited containers (Docker, Kubernetes, Runpod, systemd `CPUQuota=`).
//!
//! Without an explicit `--threads` / `--threads-batch` / `--threads-http`,
//! `llama-server` sizes its worker and HTTP thread pools from host-visible cores
//! (`std::thread::hardware_concurrency()`). On a shared multi-core host (e.g., 96
//! host cores visible in `cpuset.cpus.effective` with a 7.65-vCPU cgroup v2
//! `cpu.max`), that spawns 150+ threads and causes heavy CFS throttling on
//! CPU-offloaded tensors (`--override-tensor ...=CPU`, `--n-cpu-moe`).
//!
//! When no cgroup v2 limit is tighter than the host's parallelism (bare metal,
//! unlimited containers, or unreadable/non-Linux cgroups), this returns `None`
//! so the engine keeps its native default.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::host_memory::{parse_proc_cgroup, CGROUP_ROOT};

/// Upper bound on any single cgroup or `/proc` file read here.
const MAX_FILE: u64 = 65_536;

/// Error returned when a cgroup v2 CPU quota or cpuset list is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid cgroup CPU limit")]
pub struct CpuLimitParseError;

/// Parse a cgroup v2 `cpu.max` line (`"<quota> <period>"` or `"max <period>"`).
///
/// Returns `Ok(None)` when the quota is `"max"` (unlimited). For a finite
/// quota, returns `floor(quota / period).max(1)` so worker threads stay within
/// the sustained CFS allowance without tripping periodic throttling.
pub fn parse_cpu_max(raw: &str) -> Result<Option<u32>, CpuLimitParseError> {
    let mut parts = raw.split_whitespace();
    let (Some(quota_str), Some(period_str), None) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(CpuLimitParseError);
    };
    let period: u64 = period_str.parse().map_err(|_| CpuLimitParseError)?;
    if period == 0 {
        return Err(CpuLimitParseError);
    }
    if quota_str == "max" {
        return Ok(None);
    }
    let quota: u64 = quota_str.parse().map_err(|_| CpuLimitParseError)?;
    if quota == 0 {
        return Err(CpuLimitParseError);
    }
    let whole = (quota / period).max(1);
    Ok(Some(u32::try_from(whole).unwrap_or(u32::MAX)))
}

/// Parse a Linux CPU list (`"0-3,8-11"`, `"0,2,4"`, or empty) into its CPU count.
pub fn parse_cpuset_list(raw: &str) -> Result<Option<u32>, CpuLimitParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut count: u64 = 0;
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(CpuLimitParseError);
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start: u64 = start_s.parse().map_err(|_| CpuLimitParseError)?;
            let end: u64 = end_s.parse().map_err(|_| CpuLimitParseError)?;
            if end < start {
                return Err(CpuLimitParseError);
            }
            count = count.saturating_add(end - start + 1);
        } else {
            let _cpu: u64 = token.parse().map_err(|_| CpuLimitParseError)?;
            count = count.saturating_add(1);
        }
    }
    if count == 0 {
        return Ok(None);
    }
    Ok(Some(u32::try_from(count).unwrap_or(u32::MAX)))
}

fn read_small(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut raw = String::new();
    file.take(MAX_FILE + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cgroup file exceeds bound",
        ));
    }
    Ok(raw)
}

/// Read the tightest cgroup v2 CPU ceiling across `cgroup` and every ancestor
/// under `root` (combining `cpu.max` and `cpuset.cpus.effective` / `cpuset.cpus`).
///
/// Returns `None` if no finite limit applies or the cgroup files cannot be read
/// (advisory: never fails an engine launch).
pub fn read_cgroup_cpu_limit(root: &Path, cgroup: &str) -> Option<u32> {
    let relative = cgroup.strip_prefix('/')?;
    let components: Vec<&str> = relative.split('/').filter(|c| !c.is_empty()).collect();
    if components.iter().any(|c| matches!(*c, "." | "..")) {
        return None;
    }
    let deepest: PathBuf = components.iter().collect();
    let deepest_dir = root.join(&deepest);
    if !deepest_dir.is_dir() {
        return None;
    }

    let mut tightest: Option<u32> = None;
    for depth in (0..=components.len()).rev() {
        let dir = root.join(components[..depth].iter().collect::<PathBuf>());
        if let Ok(raw) = read_small(&dir.join("cpu.max")) {
            if let Ok(Some(cpus)) = parse_cpu_max(&raw) {
                tightest = Some(tightest.map_or(cpus, |prev| prev.min(cpus)));
            }
        }
    }

    for cpuset_file in ["cpuset.cpus.effective", "cpuset.cpus"] {
        if let Ok(raw) = read_small(&deepest_dir.join(cpuset_file)) {
            if let Ok(Some(cpus)) = parse_cpuset_list(&raw) {
                tightest = Some(tightest.map_or(cpus, |prev| prev.min(cpus)));
                break;
            }
        }
    }

    tightest
}

/// Effective cgroup v2 CPU bound strictly below `host_cpus`, or `None` when
/// unconstrained (bare metal, unlimited container, or unreadable cgroup).
pub fn cgroup_v2_cpu_limit_from(
    proc_self_cgroup: Option<&str>,
    root: &Path,
    host_cpus: u32,
) -> Option<u32> {
    if host_cpus <= 1 {
        return None;
    }
    let raw = proc_self_cgroup?;
    let membership = parse_proc_cgroup(raw).ok()?;
    let cgroup = membership.unified?;
    let limit = read_cgroup_cpu_limit(root, &cgroup)?;
    (limit > 0 && limit < host_cpus).then_some(limit)
}

/// Effective cgroup v2 CPU limit for the running process, when tighter than
/// host parallelism. Always `None` on non-Linux hosts or unconstrained Linux.
pub fn effective_cgroup_v2_cpu_limit() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let host_cpus = std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok())?;
        let proc_cgroup = read_small(Path::new("/proc/self/cgroup")).ok();
        cgroup_v2_cpu_limit_from(proc_cgroup.as_deref(), Path::new(CGROUP_ROOT), host_cpus)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hierarchy(cgroups: &[(&str, &[(&str, &str)])]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        for (cgroup, files) in cgroups {
            let dir = root.path().join(cgroup.trim_start_matches('/'));
            std::fs::create_dir_all(&dir).unwrap();
            for (name, content) in *files {
                std::fs::write(dir.join(name), content).unwrap();
            }
        }
        root
    }

    #[test]
    fn parse_cpu_max_handles_finite_fractional_sub_core_and_unlimited() {
        assert_eq!(parse_cpu_max("765000 100000\n"), Ok(Some(7)));
        assert_eq!(parse_cpu_max("800000 100000"), Ok(Some(8)));
        assert_eq!(parse_cpu_max("50000 100000"), Ok(Some(1)));
        assert_eq!(parse_cpu_max("max 100000\n"), Ok(None));
        assert!(parse_cpu_max("0 100000").is_err());
        assert!(parse_cpu_max("100000 0").is_err());
        assert!(parse_cpu_max("garbage").is_err());
    }

    #[test]
    fn parse_cpuset_list_counts_ranges_and_singles() {
        assert_eq!(parse_cpuset_list("0-95\n"), Ok(Some(96)));
        assert_eq!(parse_cpuset_list("0-3,8-11\n"), Ok(Some(8)));
        assert_eq!(parse_cpuset_list("0,2,4"), Ok(Some(3)));
        assert_eq!(parse_cpuset_list("\n"), Ok(None));
        assert!(parse_cpuset_list("4-2").is_err());
        assert!(parse_cpuset_list("0,,2").is_err());
    }

    #[test]
    fn runpod_quota_below_host_cores_bounds_threads() {
        let root = hierarchy(&[(
            "/",
            &[
                ("cpu.max", "765000 100000\n"),
                ("cpuset.cpus.effective", "0-95\n"),
            ],
        )]);
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/\n"), root.path(), 96),
            Some(7)
        );
    }

    #[test]
    fn unlimited_bare_metal_returns_none() {
        let root = hierarchy(&[
            ("/", &[("cpu.max", "max 100000\n")]),
            (
                "/system.slice",
                &[
                    ("cpu.max", "max 100000\n"),
                    ("cpuset.cpus.effective", "0-95\n"),
                ],
            ),
        ]);
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/system.slice\n"), root.path(), 96),
            None
        );
    }

    #[test]
    fn tightest_ancestor_quota_and_cpuset_win() {
        let root = hierarchy(&[
            ("/machine.slice", &[("cpu.max", "400000 100000\n")]),
            (
                "/machine.slice/pod",
                &[
                    ("cpu.max", "max 100000\n"),
                    ("cpuset.cpus.effective", "0-15\n"),
                ],
            ),
        ]);
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/machine.slice/pod\n"), root.path(), 96),
            Some(4)
        );

        let cpuset_only = hierarchy(&[(
            "/pod",
            &[
                ("cpu.max", "max 100000\n"),
                ("cpuset.cpus.effective", "0-3,8-11\n"),
            ],
        )]);
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/pod\n"), cpuset_only.path(), 96),
            Some(8)
        );
    }

    #[test]
    fn traversal_or_missing_cgroup_returns_none() {
        let root = hierarchy(&[("/", &[("cpu.max", "200000 100000\n")])]);
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/../outside\n"), root.path(), 96),
            None
        );
        assert_eq!(
            cgroup_v2_cpu_limit_from(Some("0::/missing\n"), root.path(), 96),
            None
        );
        assert_eq!(cgroup_v2_cpu_limit_from(None, root.path(), 96), None);
    }
}
