//! Command line behind the demos. `run` returns the exit code.

use crate::{denies_by_default, detect_runtime, runtime_class, slowdown, surplus, Runtime};
use std::io::Write;

type Handler = fn(&[&str], &mut dyn Write) -> i32;

const COMMANDS: [(&str, Handler); 6] = [
    ("caps", caps),
    ("runtime", runtime),
    ("seccomp", seccomp),
    ("class", class),
    ("slowdown", slow),
    ("contract", contract),
];

pub fn run(args: &[String], out: &mut dyn Write) -> i32 {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let handler = COMMANDS.iter().find(|(name, _)| a.first() == Some(name));
    match handler {
        Some((_, h)) => h(&a[1..], out),
        None => usage(out),
    }
}

fn usage(out: &mut dyn Write) -> i32 {
    let _ = writeln!(
        out,
        "usage: hardened caps|runtime|seccomp|class|slowdown|contract"
    );
    2
}

/// `caps <have,comma> <allowed,comma>`: print the capabilities to drop.
fn caps(args: &[&str], out: &mut dyn Write) -> i32 {
    let [have, allowed] = args else {
        return usage(out);
    };
    let have: Vec<&str> = have.split(',').collect();
    let allowed: Vec<&str> = allowed.split(',').collect();
    let extra = surplus(&have, &allowed);
    let _ = writeln!(out, "drop: {}", extra.join(" "));
    i32::from(!extra.is_empty())
}

fn runtime(args: &[&str], out: &mut dyn Write) -> i32 {
    let [uname_r] = args else { return usage(out) };
    let _ = writeln!(out, "{:?}", detect_runtime(uname_r));
    0
}

fn seccomp(args: &[&str], out: &mut dyn Write) -> i32 {
    let [json] = args else { return usage(out) };
    let deny = denies_by_default(json);
    let _ = writeln!(
        out,
        "{}",
        if deny {
            "default-deny"
        } else {
            "default-allow"
        }
    );
    i32::from(!deny)
}

fn class(args: &[&str], out: &mut dyn Write) -> i32 {
    let [name, handler] = args else {
        return usage(out);
    };
    let _ = write!(out, "{}", runtime_class(name, handler));
    0
}

fn slow(args: &[&str], out: &mut dyn Write) -> i32 {
    let [host, sandbox] = args else {
        return usage(out);
    };
    match (host.parse::<u64>(), sandbox.parse::<u64>()) {
        (Ok(h), Ok(s)) => match slowdown(h, s) {
            Some(r) => {
                let _ = writeln!(out, "{r:.1}x");
                0
            }
            None => usage(out),
        },
        _ => usage(out),
    }
}

/// Runtime-enforced contract: gVisor is recognised, a host kernel is not.
fn contract(_args: &[&str], out: &mut dyn Write) -> i32 {
    assert_eq!(detect_runtime("4.19.0-gvisor"), Runtime::Gvisor);
    assert_eq!(detect_runtime("6.8.0-90-generic"), Runtime::HostKernel);
    assert!(!denies_by_default(
        "{\"defaultAction\": \"SCMP_ACT_ALLOW\"}"
    ));
    let _ = writeln!(out, "contract: hardened-runtime-check-detects-runsc OK");
    0
}
