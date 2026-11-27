# Versioning

whymycmd uses **Semantic Versioning 2.0.0**: `MAJOR.MINOR.PATCH`.

- `PATCH` — bug fix, no behaviour change.
- `MINOR` — new feature or new platform support, backwards compatible.
- `MAJOR` — breaking change to the CLI, JSON envelope or database schema.

While `MAJOR` is `0`, `MINOR` is the feature release and `PATCH` is the fix release.

The version lives in one place: `[workspace.package].version` in `Cargo.toml`.
Every crate inherits it with `version.workspace = true`. The CLI `version`
command and the JSON envelope read it from the compiled crate metadata.

## Release procedure

1. Bump the workspace version.
2. Add the version to `CHANGELOG.md`.
3. Commit with the version as the only message: `v0.2.0`.
4. Tag the same commit: `git tag v0.2.0`.
5. Push commit and tag. The release workflow publishes a package whose
   description contains **only** the version string.

No detailed prose is written into release notes; details live in the docs.
