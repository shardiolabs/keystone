//! Container CPU quota observation: Linux cgroup v2 (`cpu.max`,
//! `cpuset.cpus.effective`) and cgroup v1 (`cpu.cfs_quota_us` /
//! `cpu.cfs_period_us`, `cpuset.cpus`), used to bound `llama-server` CPU thread
//! pools inside quota-limited containers (Docker, Kubernetes, Runpod, systemd
//! `CPUQuota=`).
//!
//! Without an explicit `--threads` / `--threads-batch` / `--threads-http`,
//! `llama-server` sizes its worker and HTTP thread pools from host-visible cores
//! (`std::thread::hardware_concurrency()`). On a shared multi-core host (e.g., 96
//! host cores visible in `cpuset.cpus.effective` with a 7.65-vCPU cgroup v2
//! `cpu.max`, or 24 host cores with a 5.1-vCPU cgroup v1 `cpu.cfs_quota_us`),
//! that spawns far more threads than the quota allows and causes heavy CFS
//! throttling on CPU-offloaded tensors (`--override-tensor ...=CPU`,
//! `--n-cpu-moe`).
//!
//! When no cgroup limit is tighter than the host's parallelism (bare metal,
//! unlimited containers, or unreadable/non-Linux cgroups), this returns `None`
//! so the engine keeps its native default.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::host_memory::CGROUP_ROOT;

/// Upper bound on any single cgroup or `/proc` file read here.
const MAX_FILE: u64 = 65_536;

/// Error returned when a cgroup CPU quota or cpuset list is malformed.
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

/// Parse cgroup v1 `cpu.cfs_quota_us` and `cpu.cfs_period_us` files.
///
/// Returns `Ok(None)` when the quota is negative (standard `-1` for unlimited).
/// For a finite positive quota, returns `floor(quota / period).max(1)`,
/// matching [`parse_cpu_max`].
pub fn parse_cfs_quota_period(
    quota_raw: &str,
    period_raw: &str,
) -> Result<Option<u32>, CpuLimitParseError> {
    let period: u64 = period_raw.trim().parse().map_err(|_| CpuLimitParseError)?;
    if period == 0 {
        return Err(CpuLimitParseError);
    }
    let quota: i64 = quota_raw.trim().parse().map_err(|_| CpuLimitParseError)?;
    if quota < 0 {
        return Ok(None);
    }
    if quota == 0 {
        return Err(CpuLimitParseError);
    }
    let whole = ((quota as u64) / period).max(1);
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

fn validated_components(cgroup: &str) -> Option<Vec<&str>> {
    let relative = cgroup.strip_prefix('/')?;
    let components: Vec<&str> = relative.split('/').filter(|c| !c.is_empty()).collect();
    if components.iter().any(|c| matches!(*c, "." | "..")) {
        return None;
    }
    Some(components)
}

#[derive(Debug, Default)]
struct CpuCgroupPaths {
    unified: Option<String>,
    v1_cpu: Option<String>,
    v1_cpuset: Option<String>,
}

fn parse_cpu_cgroup_paths(raw: &str) -> Option<CpuCgroupPaths> {
    let mut paths = CpuCgroupPaths::default();
    for line in raw.lines().filter(|line| !line.is_empty()) {
        let mut fields = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        if hierarchy == "0" && controllers.is_empty() {
            if paths.unified.replace(path.to_owned()).is_some() {
                return None;
            }
        } else {
            if controllers.split(',').any(|c| c == "cpu")
                && paths.v1_cpu.replace(path.to_owned()).is_some()
            {
                return None;
            }
            if controllers.split(',').any(|c| c == "cpuset")
                && paths.v1_cpuset.replace(path.to_owned()).is_some()
            {
                return None;
            }
        }
    }
    Some(paths)
}

/// Read the tightest cgroup v2 CPU ceiling across `cgroup` and every ancestor
/// under `root` (combining `cpu.max` and `cpuset.cpus.effective` / `cpuset.cpus`).
///
/// Returns `None` if no finite limit applies or the cgroup files cannot be read
/// (advisory: never fails an engine launch).
pub fn read_cgroup_cpu_limit(root: &Path, cgroup: &str) -> Option<u32> {
    let components = validated_components(cgroup)?;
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

fn read_v1_cfs_limit_in_dir(dir: &Path) -> Option<u32> {
    let quota = read_small(&dir.join("cpu.cfs_quota_us")).ok()?;
    let period = read_small(&dir.join("cpu.cfs_period_us")).ok()?;
    parse_cfs_quota_period(&quota, &period).ok().flatten()
}

/// Read the tightest cgroup v1 CPU ceiling from the `cpu` (`cpu.cfs_quota_us` /
/// `cpu.cfs_period_us`) and `cpuset` (`cpuset.effective_cpus` / `cpuset.cpus`)
/// controller mounts under `root`.
///
/// Supports both full nested hierarchies (`<mount>/<cgroup>` and ancestors) and
/// Docker/containerd bind-mounted v1 layouts where `/proc/self/cgroup` holds
/// the host path (`/docker/<id>`) while the container's own cgroup is mounted
/// directly at `<root>/cpu` (or `<root>/cpu,cpuacct`).
pub fn read_cgroup_v1_cpu_limit(
    root: &Path,
    cpu_cgroup: Option<&str>,
    cpuset_cgroup: Option<&str>,
) -> Option<u32> {
    let mut tightest: Option<u32> = None;

    if let Some(cgroup) = cpu_cgroup {
        if let Some(components) = validated_components(cgroup) {
            let mount_dir = ["cpu", "cpu,cpuacct", "cpuacct,cpu"]
                .into_iter()
                .map(|name| root.join(name))
                .find(|dir| dir.is_dir());
            if let Some(mount_dir) = mount_dir {
                let deepest: PathBuf = components.iter().collect();
                if mount_dir.join(&deepest).is_dir() {
                    for depth in (0..=components.len()).rev() {
                        let dir = mount_dir.join(components[..depth].iter().collect::<PathBuf>());
                        if let Some(cpus) = read_v1_cfs_limit_in_dir(&dir) {
                            tightest = Some(tightest.map_or(cpus, |prev| prev.min(cpus)));
                        }
                    }
                } else if let Some(cpus) = read_v1_cfs_limit_in_dir(&mount_dir) {
                    tightest = Some(tightest.map_or(cpus, |prev| prev.min(cpus)));
                }
            }
        }
    }

    if let Some(cgroup) = cpuset_cgroup {
        if let Some(components) = validated_components(cgroup) {
            let cpuset_dir = root.join("cpuset");
            if cpuset_dir.is_dir() {
                let deepest: PathBuf = components.iter().collect();
                let target = if cpuset_dir.join(&deepest).is_dir() {
                    cpuset_dir.join(&deepest)
                } else {
                    cpuset_dir
                };
                for cpuset_file in ["cpuset.effective_cpus", "cpuset.cpus"] {
                    if let Ok(raw) = read_small(&target.join(cpuset_file)) {
                        if let Ok(Some(cpus)) = parse_cpuset_list(&raw) {
                            tightest = Some(tightest.map_or(cpus, |prev| prev.min(cpus)));
                            break;
                        }
                    }
                }
            }
        }
    }

    tightest
}

/// Effective cgroup CPU bound (v2 or v1, including hybrid hosts) strictly below
/// `host_cpus`, or `None` when unconstrained (bare metal, unlimited container,
/// or unreadable cgroup).
pub fn cgroup_cpu_limit_from(
    proc_self_cgroup: Option<&str>,
    root: &Path,
    host_cpus: u32,
) -> Option<u32> {
    if host_cpus <= 1 {
        return None;
    }
    let raw = proc_self_cgroup?;
    let paths = parse_cpu_cgroup_paths(raw)?;
    let v2 = paths
        .unified
        .as_deref()
        .and_then(|cgroup| read_cgroup_cpu_limit(root, cgroup));
    let v1 = read_cgroup_v1_cpu_limit(root, paths.v1_cpu.as_deref(), paths.v1_cpuset.as_deref());
    let limit = match (v2, v1) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }?;
    (limit > 0 && limit < host_cpus).then_some(limit)
}

/// Host online CPU count as seen by `sysconf(_SC_NPROCESSORS_ONLN)` / C++
/// `std::thread::hardware_concurrency()` (reads `/sys/devices/system/cpu/online`,
/// ignoring cgroup CPU quotas).
///
/// Using `std::thread::available_parallelism()` here would be wrong on Linux:
/// Rust's stdlib already clamps `available_parallelism()` to the container's
/// cgroup v1/v2 CPU quota, which would make `limit < host_cpus` evaluate false
/// inside quota-limited containers while `llama-server` still spawns threads
/// for all online host cores.
#[cfg(target_os = "linux")]
fn host_online_cpus_from(sysfs_online_path: &Path) -> Option<u32> {
    if let Ok(raw) = read_small(sysfs_online_path) {
        if let Ok(Some(cpus)) = parse_cpuset_list(&raw) {
            return Some(cpus);
        }
    }
    std::thread::available_parallelism()
        .ok()
        .and_then(|n| u32::try_from(n.get()).ok())
}

/// Effective cgroup CPU limit for the running process, when tighter than host
/// online CPUs. Always `None` on non-Linux hosts or unconstrained Linux.
pub fn effective_cgroup_cpu_limit() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let host_cpus = host_online_cpus_from(Path::new("/sys/devices/system/cpu/online"))?;
        let proc_cgroup = read_small(Path::new("/proc/self/cgroup")).ok();
        cgroup_cpu_limit_from(proc_cgroup.as_deref(), Path::new(CGROUP_ROOT), host_cpus)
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
    fn parse_cfs_quota_period_handles_finite_sub_core_and_unlimited() {
        assert_eq!(parse_cfs_quota_period("510000\n", "100000\n"), Ok(Some(5)));
        assert_eq!(parse_cfs_quota_period("800000", "100000"), Ok(Some(8)));
        assert_eq!(parse_cfs_quota_period("50000", "100000"), Ok(Some(1)));
        assert_eq!(parse_cfs_quota_period("-1\n", "100000\n"), Ok(None));
        assert!(parse_cfs_quota_period("0", "100000").is_err());
        assert!(parse_cfs_quota_period("100000", "0").is_err());
        assert!(parse_cfs_quota_period("garbage", "100000").is_err());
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
    fn runpod_v2_quota_below_host_cores_bounds_threads() {
        let root = hierarchy(&[(
            "/",
            &[
                ("cpu.max", "765000 100000\n"),
                ("cpuset.cpus.effective", "0-95\n"),
            ],
        )]);
        assert_eq!(
            cgroup_cpu_limit_from(Some("0::/\n"), root.path(), 96),
            Some(7)
        );
    }

    #[test]
    fn runpod_v1_hybrid_bind_mount_bounds_threads() {
        // Matches real Runpod Community container layout: hybrid cgroup v1 +
        // systemd v2 line, with container's v1 cgroups bind-mounted at
        // `/sys/fs/cgroup/{cpu,cpuacct,cpuset}` while `/proc/self/cgroup`
        // reports the host path `/docker/<id>`.
        let root = hierarchy(&[
            (
                "/cpu,cpuacct",
                &[
                    ("cpu.cfs_quota_us", "510000\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            ("/cpuset", &[("cpuset.cpus", "0-23\n")]),
        ]);
        let proc_cgroup = "\
11:cpu,cpuacct:/docker/3107ce8bac21\n\
7:cpuset:/docker/3107ce8bac21\n\
0::/docker/3107ce8bac21\n";
        assert_eq!(
            cgroup_cpu_limit_from(Some(proc_cgroup), root.path(), 24),
            Some(5)
        );
    }

    #[test]
    fn v1_nested_hierarchy_honours_tightest_ancestor_and_unlimited() {
        let root = hierarchy(&[
            (
                "/cpu",
                &[
                    ("cpu.cfs_quota_us", "-1\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            (
                "/cpu/docker",
                &[
                    ("cpu.cfs_quota_us", "600000\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            (
                "/cpu/docker/pod",
                &[
                    ("cpu.cfs_quota_us", "-1\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            ("/cpuset/docker/pod", &[("cpuset.cpus", "0-15\n")]),
        ]);
        let proc_cgroup = "\
11:cpu,cpuacct:/docker/pod\n\
7:cpuset:/docker/pod\n";
        assert_eq!(
            cgroup_cpu_limit_from(Some(proc_cgroup), root.path(), 24),
            Some(6)
        );

        let unlimited = hierarchy(&[(
            "/cpu",
            &[
                ("cpu.cfs_quota_us", "-1\n"),
                ("cpu.cfs_period_us", "100000\n"),
            ],
        )]);
        assert_eq!(
            cgroup_cpu_limit_from(Some("11:cpu,cpuacct:/docker/pod\n"), unlimited.path(), 24),
            None
        );
    }

    #[test]
    fn v1_cpuset_tighter_than_quota_wins() {
        let root = hierarchy(&[
            (
                "/cpu",
                &[
                    ("cpu.cfs_quota_us", "-1\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            ("/cpuset", &[("cpuset.cpus", "0-3\n")]),
        ]);
        let proc_cgroup = "\
11:cpu,cpuacct:/docker/pod\n\
7:cpuset:/docker/pod\n";
        assert_eq!(
            cgroup_cpu_limit_from(Some(proc_cgroup), root.path(), 24),
            Some(4)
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
            cgroup_cpu_limit_from(Some("0::/system.slice\n"), root.path(), 96),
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
            cgroup_cpu_limit_from(Some("0::/machine.slice/pod\n"), root.path(), 96),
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
            cgroup_cpu_limit_from(Some("0::/pod\n"), cpuset_only.path(), 96),
            Some(8)
        );
    }

    #[test]
    fn traversal_or_missing_cgroup_returns_none() {
        let root = hierarchy(&[
            ("/", &[("cpu.max", "200000 100000\n")]),
            (
                "/cpu",
                &[
                    ("cpu.cfs_quota_us", "200000\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
        ]);
        assert_eq!(
            cgroup_cpu_limit_from(Some("0::/../outside\n"), root.path(), 96),
            None
        );
        assert_eq!(
            cgroup_cpu_limit_from(Some("11:cpu,cpuacct:/../outside\n"), root.path(), 96),
            None
        );
        assert_eq!(
            cgroup_cpu_limit_from(Some("0::/missing\n"), root.path(), 96),
            None
        );
        assert_eq!(cgroup_cpu_limit_from(None, root.path(), 96), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_online_cpus_reads_sysfs_online_ignoring_cgroup_quota() {
        let dir = tempfile::tempdir().unwrap();
        let online = dir.path().join("online");
        std::fs::write(&online, "0-63\n").unwrap();
        assert_eq!(host_online_cpus_from(&online), Some(64));

        // Verify the exact Runpod RTX 3090 container layout (8.5 vCPU quota on
        // 64 online host CPUs) bounds llama-server to 8 threads.
        let root = hierarchy(&[
            (
                "/cpu,cpuacct",
                &[
                    ("cpu.cfs_quota_us", "850000\n"),
                    ("cpu.cfs_period_us", "100000\n"),
                ],
            ),
            ("/cpuset", &[("cpuset.cpus", "0-63\n")]),
        ]);
        let host_cpus = host_online_cpus_from(&online).unwrap();
        assert_eq!(
            cgroup_cpu_limit_from(
                Some("8:cpu,cpuacct:/docker/abc\n7:cpuset:/docker/abc\n0::/docker/abc\n"),
                root.path(),
                host_cpus
            ),
            Some(8)
        );
    }
}
