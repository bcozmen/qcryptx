# QCryptX Roadmap

QCryptX (`qcryptx`, public API class `PyCrypt`) is an early-stage Python encryption toolkit. This roadmap is an implementation plan, not a security certification. The project is **not production-ready** and has not received an independent security audit.

## Current baseline

- Python 3.10+; setuptools-based `pyproject.toml` packaging.
- AES-256-GCM, Argon2id password encryption, and hybrid RSA-OAEP operations.
- PYCR containers for text/regular files and PYCS containers for chunked streaming.
- Python API, `qcryptx` CLI, basic key management, tests, and GitHub Actions workflows.
- Version 0.1.0 is published on PyPI; a clean-environment installation smoke test remains.

## Priorities

### P0 — Release and installation

- [x] Define package metadata and the `qcryptx` console entry point.
- [x] Add test and tag-triggered PyPI trusted-publisher workflows.
- [x] Build a 0.1.0 wheel locally.
- [x] Verify CI, wheel, source distribution, and `twine check` on the release tag.
- [x] Publish 0.1.0 to PyPI through the trusted-publisher workflow.
- [ ] Test a clean installation from PyPI and `qcryptx --help`.
- [ ] Publish release notes and verify documentation links and badges.

### P1 — Cryptographic formats and security

- [ ] Write formal PYCR and PYCS specifications: fields, encoding, limits, authentication, and error behavior.
- [ ] Define backward-compatibility and migration behavior for format changes, including pre-release PYCS files.
- [ ] Fuzz and property-test all binary parsers, headers, chunk ordering, truncation, and finalization records.
- [ ] Review nonce allocation, key derivation, KDF parameters, key separation, and associated-data coverage.
- [ ] Commission an independent security review before production use.

### P1 — Key lifecycle

- [ ] Design a password-protected symmetric-key vault with authenticated storage.
- [ ] Integrate key IDs and `KeyManager` with the public API and CLI.
- [ ] Specify safe key permissions, rotation, revocation, backup, recovery, and deletion behavior.
- [ ] Add OS keychain integration where appropriate and document key lifecycle expectations.
- [ ] Add public-key fingerprint and identity handling.

### P2 — API and file workflows

- [ ] Stabilize public API names, exceptions, and supported-option validation.
- [ ] Review symlink handling, file permissions, destination collisions, and interrupted operations.
- [ ] Specify file metadata preservation policy.
- [ ] Add directory and multi-file operations only after single-file format/security review.
- [ ] Consider X25519 hybrid encryption and Ed25519 signatures with reviewed protocol designs.

### P2 — Developer experience

- [ ] Add Ruff formatting/linting, type checking, coverage reporting, and dependency auditing to CI.
- [ ] Expand supported-platform and non-editable installation testing.
- [ ] Improve CLI progress feedback and key-management commands without exposing secrets in arguments or logs.
- [ ] Maintain examples and user documentation alongside API changes.

## Out of scope until reviewed

Do not add custom cryptographic primitives, unauthenticated modes, or protocol complexity solely to increase algorithm count. Use established libraries and obtain design review for new constructions.

## Definition of production readiness

QCryptX should not be considered production-ready until:

1. Supported formats and threat models are documented and independently reviewed.
2. Key material lifecycle and at-rest protection are specified and tested.
3. Parsing and streaming behavior withstand fuzzing and adversarial tests.
4. Supported installation/build paths are verified across supported platforms.
5. The public API, compatibility policy, and security limitations are documented.
6. An independent security review has been completed and findings addressed.
