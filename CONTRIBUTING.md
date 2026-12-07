## Tasks

The tasks need [cargo-make](https://crates.io/crates/cargo-make) and
[cargo-nextest](https://nexte.st).

| Task | Command |
|---|---|
| Regenerate the library sources | `cargo run -p provasm-gen -- generate .` |
| Compare the built bytes with the proved bytes | `cargo run -p provasm-gen -- check .` |
| Format | `cargo make format` |
| Lint | `cargo make clippy` |
| Test | `cargo make test` |

The checker builds every generated crate for three `aarch64` and three `x86_64` targets: Linux, macOS and Windows. Install
them with `rustup target add`. The checker also needs clang. With `REFERENCE_CC` set to a
compiler using the GNU assembler, it assembles its reference objects with that one.
