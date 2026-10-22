<p align="center"><img src="assets/course-image.png" width="160" alt="Hardened Containers"></p>

# Hardened Containers

gVisor, seccomp and capability audits, tested to 100%.

Tested Rust code for the third course of the Sandboxing specialization: capability and seccomp audits, runtime detection and a RuntimeClass manifest, each run for real against gVisor.

## Examples

| example | what it does |
|---|---|
| [`src`](src) | caps, runtime, seccomp, class and slowdown, plus a contract line |

## Prerequisites

- A Linux terminal and Docker
- Rust 1.80 or newer

## Installation

```sh
git clone https://github.com/paiml/sbx-c3-hardened-containers
cd sbx-c3-hardened-containers
cargo build --release
```

Requires a Rust toolchain; the scenes also use Docker and gVisor (`runsc`).

## Usage

```sh
cargo run -q -- caps            # capability audit
cargo run -q -- runtime         # runtime detection
cargo run -q -- seccomp         # seccomp default-action check
bash scripts/coverage.sh        # 100% line coverage gate
```

## Contributing

Open a pull request against `main`. Every decision lives in a pure function with a test; `scripts/coverage.sh` must stay at 100%.

## License

MIT. See `LICENSE`.

---

<sub>Generated — do not edit by hand. Edit `course.toml` and re-render.</sub>
