# Repository Guidelines

## Project Structure

- Find transport code in `quiche/src/`, HTTP/3 in `quiche/src/h3/`, and
  congestion control in `quiche/src/recovery/`.
- `tokio-quiche/` provides async integration. `apps/` and `h3i/` contain CLI
  tools. `qlog/`, `netlog/`, and `qlog-dancer/` handle logs and visualization.
- Unit tests live alongside source. Integration tests live in crate `tests/`
  directories. Use `--manifest-path` to check or format `fuzz/` and
  `tools/http3_test/` since both are outside the workspace.

Use crate READMEs and Rustdoc for module-specific details.

## Build and Development

See the README for [build setup](README.md#building) and
[CLI examples](README.md#command-line-apps). Follow the feature and platform
settings in [stable CI](.github/workflows/stable.yml). Avoid `--all-features`
for normal tests because it enables `fuzzing`, which bypasses packet
protection. TLS changes must support `boring` 4.x and 5.x.

- `cargo build --workspace` builds all workspace crates.
- `cargo clippy --workspace -- -D warnings` runs Clippy with warnings as errors.

## Coding Style

Run `cargo +nightly fmt` after every code change. Follow `rustfmt.toml`:
indent with four spaces, use an 82-column line width, and write one import
per `use`. Use `snake_case` for functions and modules and `PascalCase` for
types. Use `pub(crate)` for internal interfaces and document public APIs.

Use enums for mutually exclusive protocol states. Derive state from
authoritative data rather than duplicating it. Match lifecycle states
exhaustively when a new variant could change transitions or cleanup.

Keep QUIC offsets and cumulative byte counters in `u64` to avoid overflow
on 32-bit targets.

Keep the Rust FFI and `quiche/include/quiche.h` in sync. Preserve existing
C ABI values and keep new unsafe code in `quiche/` at FFI boundaries.

## Testing

Name tests for the behavior they verify. Use Rust's built-in test harness
and `rstest` for parameterized cases. Reuse `Pipe` in
`quiche/src/test_utils.rs` for in-memory QUIC tests. Cover changed behavior
that existing tests do not exercise.

- `cargo test --workspace --all-targets` runs tests across workspace targets.
- `cargo test --workspace --doc` runs doctests separately.

For shared recovery changes, test CUBIC and BBR2. Derive congestion window
expectations from bytes sent or acknowledged, since BoringSSL and
certificate updates can change handshake sizes.

## Commits and Pull Requests

Use a short, imperative subject, usually `<area>: <change>`, such as
`tokio-quiche: report why a client handshake closed`. In both the commit
body and the pull request description, link related issues and summarize
what changed and why.

For each issue the change closes, add a GitHub closing reference such as
`Fixes #123.` to the commit body.
