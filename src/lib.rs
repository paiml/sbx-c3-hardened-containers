//! Audit helpers for hardened containers: capability sets, seccomp profiles,
//! runtime detection (runc vs gVisor) and a RuntimeClass manifest.

pub mod cli;

/// Capabilities in `have` that are not in `allowed`: the surplus to drop.
pub fn surplus<'a>(have: &[&'a str], allowed: &[&str]) -> Vec<&'a str> {
    have.iter()
        .copied()
        .filter(|c| !allowed.contains(c))
        .collect()
}

/// Which kernel the workload really talks to.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Runtime {
    Gvisor,
    HostKernel,
}

/// Decide from a `uname -r` string: gVisor's sandbox kernel reports itself.
pub fn detect_runtime(uname_r: &str) -> Runtime {
    if uname_r.contains("gvisor") {
        Runtime::Gvisor
    } else {
        Runtime::HostKernel
    }
}

/// The default action of a Docker-style seccomp profile JSON, if present.
pub fn default_action(profile_json: &str) -> Option<&str> {
    let key = "\"defaultAction\"";
    let rest = &profile_json[profile_json.find(key)? + key.len()..];
    let rest = &rest[rest.find('"')? + 1..];
    Some(&rest[..rest.find('"')?])
}

/// True when a profile denies by default (anything but ALLOW).
pub fn denies_by_default(profile_json: &str) -> bool {
    default_action(profile_json).is_some_and(|a| a != "SCMP_ACT_ALLOW")
}

/// A RuntimeClass manifest that routes pods to the `runsc` handler.
pub fn runtime_class(name: &str, handler: &str) -> String {
    format!(
        "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata:\n  name: {name}\nhandler: {handler}\n"
    )
}

/// Slowdown of a sandboxed run versus the host, as a ratio of durations.
pub fn slowdown(host_ms: u64, sandbox_ms: u64) -> Option<f64> {
    if host_ms == 0 {
        None
    } else {
        Some(sandbox_ms as f64 / host_ms as f64)
    }
}
