//! Host/container hardware summary for `pq.context`'s `hardware_ref`.
//!
//! Reads `/proc` and cgroup v2 limits on Linux and falls back cleanly on macOS
//! or other platforms when `PQ_MEASUREMENT_HARDWARE_REF` is unset.

use std::fs;
use std::path::Path;

/// Build `pq.context`'s `hardware_ref`: uses `PQ_MEASUREMENT_HARDWARE_REF` if
/// non-empty, otherwise inspects `/proc` and cgroup v2 to produce a compact
/// single-line hardware descriptor.
pub fn hardware_ref() -> String {
    if let Ok(explicit) = std::env::var("PQ_MEASUREMENT_HARDWARE_REF")
        && !explicit.trim().is_empty()
    {
        return explicit;
    }
    detected_summary()
}

pub(crate) fn detected_summary() -> String {
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let cores = std::thread::available_parallelism()
        .map_or_else(|_| "unknown".to_string(), |cores| cores.to_string());
    let cpu_model = field("/proc/cpuinfo", "model name")
        .or_else(|| field("/proc/cpuinfo", "Hardware"))
        .unwrap_or_else(|| "unknown".to_string());
    let affinity =
        field("/proc/self/status", "Cpus_allowed_list").unwrap_or_else(|| "unknown".into());
    let visible_mem_mib = field("/proc/meminfo", "MemTotal")
        .and_then(|value| value.split_whitespace().next()?.parse::<u64>().ok())
        .map(|kib| format!("{}MiB", kib / 1024))
        .unwrap_or_else(|| "unknown".into());
    let (cpu_quota, mem_limit) = cgroup_limits(Path::new("/sys/fs/cgroup"), &own_cgroup());
    // `max` only where a cgroup says so; `unknown` where none could be read.
    let quota_str = match cpu_quota {
        Limit::Bounded(quota) => format!("{quota:.2}"),
        Limit::Unbounded => "max".into(),
        Limit::Unknown => "unknown".into(),
    };
    let cgroup_mem_str = match mem_limit {
        Limit::Bounded(bytes) => format!("{}MiB", (bytes as u64) >> 20),
        Limit::Unbounded => "max".into(),
        Limit::Unknown => "unknown".into(),
    };

    // Whether this binary runs natively or under an emulator (QEMU user
    // mode, Rosetta) is not something the process can tell reliably;
    // `PQ_MEASUREMENT_HARDWARE_REF` is where a deployment states it.
    format!(
        "detected:{os}/{arch};execution=unknown;cpu={cpu_model};parallelism={cores};affinity={affinity};cgroup_cpus={quota_str};mem={visible_mem_mib};cgroup_mem={cgroup_mem_str}"
    )
}

fn field(file: &str, key: &str) -> Option<String> {
    let text = fs::read_to_string(file).ok()?;
    value_of(&text, key)
}

fn value_of(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == key).then(|| value.trim().to_string())
    })
}

fn own_cgroup() -> String {
    fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("0::/").map(str::to_owned))
        })
        .unwrap_or_default()
}

/// A cgroup limit: a value, an explicit `max`, or no cgroup file read.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Limit {
    Bounded(f64),
    Unbounded,
    Unknown,
}

/// The tightest limit over the cgroup levels that state one.
fn tightest(limits: impl Iterator<Item = Option<f64>>) -> Limit {
    let mut seen = false;
    let mut tightest: Option<f64> = None;
    for limit in limits {
        seen = true;
        if let Some(value) = limit {
            tightest = Some(tightest.map_or(value, |current| current.min(value)));
        }
    }
    match (seen, tightest) {
        (_, Some(value)) => Limit::Bounded(value),
        (true, None) => Limit::Unbounded,
        (false, None) => Limit::Unknown,
    }
}

fn cgroup_limits(root: &Path, group: &str) -> (Limit, Limit) {
    let mut path = root.join(group);
    if !path.is_dir() {
        path = root.to_path_buf();
    }
    // Each level that has the file: `Some(limit)`, or `Some(None)` for `max`.
    let cpu = |p: &Path| {
        let value = fs::read_to_string(p.join("cpu.max")).ok()?;
        let (quota, period) = value.trim().split_once(' ')?;
        let period = period.parse::<u64>().ok().filter(|&period| period > 0);
        Some(
            quota
                .parse::<u64>()
                .ok()
                .zip(period)
                .map(|(quota, period)| quota as f64 / period as f64),
        )
    };
    let memory = |p: &Path| {
        let value = fs::read_to_string(p.join("memory.max")).ok()?;
        Some(value.trim().parse::<u64>().ok().map(|bytes| bytes as f64))
    };
    let levels = || {
        path.ancestors()
            .take_while(|ancestor| ancestor.starts_with(root))
    };
    (
        tightest(levels().filter_map(cpu)),
        tightest(levels().filter_map(memory)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_non_empty_and_names_arch() {
        let summary = detected_summary();
        assert!(!summary.is_empty());
        assert!(summary.contains(std::env::consts::ARCH));
    }

    #[test]
    fn an_unread_limit_is_unknown_and_max_is_unbounded() {
        assert_eq!(tightest(std::iter::empty()), Limit::Unknown);
        assert_eq!(tightest([None, None].into_iter()), Limit::Unbounded);
        assert_eq!(
            tightest([None, Some(4.0), Some(2.0)].into_iter()),
            Limit::Bounded(2.0)
        );
        let missing = cgroup_limits(Path::new("/definitely/not/a/cgroup"), "");
        assert_eq!(missing, (Limit::Unknown, Limit::Unknown));
    }

    #[test]
    fn proc_field_lookup_matches_exact_key() {
        let cpuinfo = "processor\t: 0\nmodel name\t: AMD EPYC 9454P\n";
        assert_eq!(
            value_of(cpuinfo, "model name").as_deref(),
            Some("AMD EPYC 9454P")
        );
        assert_eq!(value_of(cpuinfo, "model"), None);
    }
}
