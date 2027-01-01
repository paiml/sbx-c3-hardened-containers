# hardened CLI

Capability and seccomp audits, runtime detection and a RuntimeClass manifest for hardened containers.

## Installation

```sh
git clone https://github.com/paiml/sbx-c3-hardened-containers
cd sbx-c3-hardened-containers
cargo build --release
```

Requires a Rust toolchain; the scenes also use Docker and gVisor (`runsc`).

## Contributing

Open a pull request against `main`. Every decision lives in a pure function with a test; `scripts/coverage.sh` must stay at 100%.

## License

MIT. See [`LICENSE`](../../LICENSE).

## Run

```bash
cargo run -q -- caps chown,net_raw,sys_admin chown               # capabilities to drop: have, allowed
cargo run -q -- runtime "$(uname -r)"                            # which kernel answers: gVisor or the host
cargo run -q -- seccomp '{"defaultAction": "SCMP_ACT_ERRNO"}'    # does the profile deny by default
cargo run -q -- class gvisor runsc                               # RuntimeClass manifest: name, handler
cargo run -q -- slowdown 100 400                                 # host ms, sandbox ms, as a ratio
cargo run -q -- contract                                         # check the detection contract
bash scripts/coverage.sh                                         # 100% line coverage gate
```

Run from the repository root. `caps` exits 1 when there is something to drop, `seccomp` exits 1 when the profile allows by default.

| file | |
|---|---|
| `../../src/cli.rs` | the command dispatcher |

---

<sub>Generated — do not edit by hand. Edit `examples/hardened/example.toml` and re-render.</sub>
