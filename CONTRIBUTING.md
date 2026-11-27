# Contributing

## Clean-room rule

This repository is a clean-room reimplementation. Do **not** read, copy, grep,
decompile or translate files from any reference implementation or its
documentation bundle. Implement behaviour from the contract documents in this
repository and from public Microsoft platform documentation. Do not bring in
reference assets, string tables, README text or code — even as a "temporary
placeholder". If a detail is missing, design it independently or ask for a
contract change.

## Crate ownership

One crate per lane, one agent (or contributor) per crate. Work only inside your
assigned crate directory. The root `Cargo.toml`, `Cargo.lock`,
`whymycmd-core/**` and other lanes' crates are off-limits; request changes to
shared types in `whymycmd-core` through the build agent instead of editing them
locally. All workspace members are declared up front, so no lane needs to touch
the manifest.

## Before you finish

- `cargo fmt --all -- --check`
- `cargo clippy -p <your-crate> --all-targets`
- `cargo test -p <your-crate>`

Keep public data types camelCase in JSON, attach an `EvidenceKind` and a
`Confidence` to every fact, and map failures to the shared `Error`/exit codes.
No network calls at runtime. Do not commit secrets, logs or generated databases.
