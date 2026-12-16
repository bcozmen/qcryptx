# QCryptX: Current Project Status

| Property | Value |
| --- | --- |
| Project | QCryptX |
| Distribution / import package | `qcryptx` |
| Public Python API class | `PyCrypt` |
| Version target | 0.1.0 |
| Supported Python | 3.10+ |
| Stage | Early prototype / proof of concept |
| Security status | Not production-ready; no independent audit |

> **Security notice:** QCryptX is experimental. Do not rely on it for sensitive or production data. An automated test suite does not establish cryptographic security.

## Overview

QCryptX combines cryptographic providers, container formats, input/output handlers, a Python API, and a terminal interface. The package uses established libraries for cryptographic primitives; its custom containers, key management, and workflows still require review and hardening.

## Implemented components

| Area | Current implementation | Status |
| --- | --- | --- |
| Symmetric encryption | AES-256-GCM | Implemented; review needed |
| Password encryption | Argon2id-derived key with AES-GCM | Implemented; review needed |
| Asymmetric encryption | Hybrid RSA-OAEP and AES-GCM | Implemented; review needed |
| Text API | UTF-8 through `PyCrypt` | Implemented |
| Regular files | PYCR container | Implemented; currently bounded in-memory path |
| Large files | Chunked PYCS streaming format | Initial implementation |
| Key generation | AES, RSA, X25519, Ed25519 | Implemented in providers |
| Key management | Encrypted private-key serialization, metadata, listing and deletion | Initial; not integrated with the public engine |
| Terminal UI | `qcryptx` command | Initial implementation |
| Packaging | `pyproject.toml`, console entry point, CI and release workflow | Configured for initial release |

## Python API

```python
from qcryptx import PyCrypt

crypto = PyCrypt()
encrypted = crypto.encrypt_text(
    "Hello, QCryptX!",
    method="password",
    password="example-password",
)
plaintext = crypto.decrypt_text(encrypted, password="example-password")
print(plaintext)
```

The API supports password, symmetric-key, and asymmetric text operations. File encryption supports the PYCR container and optional PYCS streaming. Decryption detects PYCR/PYCS by the container signature.

## Terminal interface

The installed `qcryptx` command provides:

- `encrypt-text` and `decrypt-text` (ciphertext is Base64 on the command line).
- `encrypt-file` and `decrypt-file` (password, symmetric, and asymmetric modes where supported).
- Streaming file encryption with `--streaming`.
- `keygen-aes` and `keygen-rsa`.

Passwords are prompted for interactively. Use `qcryptx --help` for the current command list. Vault operations, progress indicators, and richer terminal interaction are not implemented.

## Data formats and file handling

- **PYCR:** header metadata is authenticated as AES-GCM associated data. The format is custom and needs a published specification and independent review.
- **PYCS:** chunk records and a finalization record are authenticated; streaming output is written to a temporary file and published only after successful verification. Version migration and compatibility behavior need specification.
- Regular file handlers refuse to overwrite existing outputs and clean up temporary files. File metadata preservation and broader symlink/permission policies need additional work.
- The 0.1.0 per-file streaming key derivation changes compatibility for files encrypted by earlier pre-release code. Such files may require a legacy reader or re-encryption.

## Key management

Basic key generation and encrypted private-key serialization are available. The following are not yet integrated or implemented:

- A password-protected symmetric-key vault connected to the public API.
- Key IDs as API inputs, key rotation/revocation, backup and recovery.
- OS keychain integration and a documented key lifecycle.
- Public-key fingerprints and identity handling.

## Test status

The current suite contains **122 tests** and covers provider round trips, validation, authentication failures, containers, handlers, streaming, key management, and CLI workflows. It is not a substitute for property-based testing, fuzzing, platform testing, or an independent security audit.

## Remaining high-priority work

1. Review and document PYCR/PYCS threat models, parsing rules, and version compatibility.
2. Add fuzz/property testing for binary parsers and adversarial stream records.
3. Integrate and harden key management; define permissions, lifecycle, backup, and recovery.
4. Test wheel and source-distribution installation on supported Python/platform combinations.
5. Obtain an independent cryptographic security review before production use.

## Release status

Version 0.1.0 is published on PyPI. The tagged GitHub Actions workflow completed successfully, building and publishing the wheel and source distribution. A clean-environment installation smoke test remains to be recorded.
