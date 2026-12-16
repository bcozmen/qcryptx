# QCryptX: Current Status

| Property | Value |
| --- | --- |
| Package | `qcryptx` |
| Python API | `PyCrypt` |
| Version | 0.1.0 |
| Python | 3.10+ |
| Stage | Early prototype |
| Security | Experimental; not independently audited |

> **Warning:** Do not use QCryptX to protect sensitive or production data. Passing tests and using established cryptographic libraries do not constitute a security audit.

## Current capabilities

| Feature | Implementation | Status |
| --- | --- | --- |
| Symmetric encryption | AES-256-GCM | Implemented; needs security review |
| Password encryption | Argon2id and AES-GCM | Implemented; needs security review |
| Asymmetric encryption | RSA-OAEP hybrid encryption | Implemented; needs security review |
| Text API | `PyCrypt` | Implemented |
| Regular file API | PYCR container | Implemented |
| Streaming file API | PYCS chunked container | Implemented |
| Key generation and management | AES, RSA, X25519, Ed25519 | Initial implementation |
| Terminal interface | `qcryptx` command | Initial implementation |

## Python API example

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

This is a usage example, not a recommendation to hard-code passwords.

## Terminal interface

The CLI supports text and file encryption/decryption, streaming, AES key generation, and RSA key-pair generation. Run `qcryptx --help` for the available commands.

```sh
qcryptx keygen-aes aes.key
qcryptx encrypt-file document.pdf --method symmetric --key-file aes.key
qcryptx decrypt-file document.pdf.pycr --output restored.pdf --method symmetric --key-file aes.key
qcryptx encrypt-file large.bin --method password --streaming
```

## Important gaps

- No integrated password-protected symmetric-key vault or key IDs in the public API.
- Custom PYCR/PYCS formats need independent design review, documented specifications, and migration policy.
- Key rotation, revocation, recovery, and OS keychain integration are not implemented.
- X25519 hybrid encryption, digital signatures, directory encryption, and multiple recipients are not implemented.
- Tests cover current workflows but should be supplemented with fuzzing, property tests, and an independent security audit.
- First PyPI publication of 0.1.0 is pending the tagged release workflow.

## Current release checklist

- [x] Package metadata and `qcryptx` console entry point.
- [x] GitHub Actions CI and PyPI trusted-publisher workflow.
- [x] Buildable 0.1.0 wheel.
- [ ] Verify CI on GitHub Actions for the release commit.
- [ ] Publish 0.1.0 and verify installation from PyPI.

## Direction

The next engineering priorities are format and key-management hardening, publishing clear threat-model and format documentation, and obtaining an independent security review before considering production use.
