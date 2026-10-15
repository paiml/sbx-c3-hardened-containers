use hardened::cli::run;
use hardened::*;

fn cli(a: &[&str]) -> (i32, String) {
    let args: Vec<String> = a.iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let rc = run(&args, &mut out);
    (rc, String::from_utf8(out).unwrap())
}

#[test]
fn surplus_lists_only_extra_caps() {
    assert_eq!(surplus(&["a", "b", "c"], &["b"]), ["a", "c"]);
    assert!(surplus(&["a"], &["a"]).is_empty());
}

#[test]
fn runtime_detection() {
    assert_eq!(detect_runtime("4.19.0-gvisor"), Runtime::Gvisor);
    assert_eq!(detect_runtime("6.8.0-generic"), Runtime::HostKernel);
}

#[test]
fn seccomp_default_action_parsing() {
    assert_eq!(
        default_action("{\"defaultAction\": \"SCMP_ACT_ERRNO\"}"),
        Some("SCMP_ACT_ERRNO")
    );
    assert_eq!(default_action("{}"), None);
    assert_eq!(default_action("{\"defaultAction\": "), None);
    assert_eq!(default_action("{\"defaultAction\": \"x"), None);
    assert!(denies_by_default("{\"defaultAction\": \"SCMP_ACT_ERRNO\"}"));
    assert!(!denies_by_default(
        "{\"defaultAction\": \"SCMP_ACT_ALLOW\"}"
    ));
    assert!(!denies_by_default("{}"));
}

#[test]
fn manifest_and_slowdown() {
    assert!(runtime_class("gvisor", "runsc").contains("handler: runsc"));
    assert_eq!(slowdown(0, 5), None);
    assert_eq!(slowdown(10, 25), Some(2.5));
}

#[test]
fn cli_paths() {
    assert_eq!(cli(&["caps", "a,b", "a"]), (1, "drop: b\n".into()));
    assert_eq!(cli(&["caps", "a", "a"]), (0, "drop: \n".into()));
    assert_eq!(cli(&["runtime", "4.19.0-gvisor"]).1, "Gvisor\n");
    assert_eq!(cli(&["runtime", "6.8.0"]).1, "HostKernel\n");
    assert_eq!(
        cli(&["seccomp", "{\"defaultAction\": \"SCMP_ACT_ERRNO\"}"]),
        (0, "default-deny\n".into())
    );
    assert_eq!(cli(&["seccomp", "{}"]), (1, "default-allow\n".into()));
    assert!(cli(&["class", "gvisor", "runsc"])
        .1
        .starts_with("apiVersion: node.k8s.io/v1"));
    assert_eq!(cli(&["slowdown", "10", "25"]), (0, "2.5x\n".into()));
    assert_eq!(cli(&["slowdown", "0", "25"]).0, 2);
    assert_eq!(cli(&["slowdown", "x", "25"]).0, 2);
    assert_eq!(
        cli(&["contract"]),
        (
            0,
            "contract: hardened-runtime-check-detects-runsc OK\n".into()
        )
    );
    assert_eq!(cli(&[]).0, 2);
    for c in ["caps", "runtime", "seccomp", "class", "slowdown", "bogus"] {
        assert_eq!(cli(&[c]).0, 2);
    }
}

#[test]
fn binary_runs_end_to_end() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_hardened"))
        .arg("contract")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout)
        .contains("contract: hardened-runtime-check-detects-runsc OK"));
}
