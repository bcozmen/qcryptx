QCryptX
Project Roadmap, Architecture & Technical Backlog

Project: QCryptX (Python API class: PyCrypt)
Package: qcryptx
Language: Python 3.10+
Purpose: Modular encryption toolkit for text and files, supporting symmetric, asymmetric and password-based encryption, with built-in key management.

Current status: Early prototype / Proof of Concept
Security status: Not production-ready or independently audited.

1. Project Vision

PyCrypt aims to become a modular Python encryption toolkit that provides:

Text encryption and decryption.
File encryption and decryption.
Large-file streaming encryption.
Symmetric encryption.
Asymmetric encryption.
Password-based encryption.
Cryptographic key generation.
Key storage and management.
Digital signatures.
Versioned encrypted data formats.
Command-line interface.
Public Python API.
Multiple-recipient encryption.
Secure key vault.

The toolkit should hide cryptographic complexity behind a consistent interface while allowing advanced users to configure supported algorithms.

Core Design Principles
Never implement cryptographic primitives from scratch.
Use established cryptographic libraries.
Separate algorithms from input/output handling.
Separate key management from encryption logic.
Authenticate encrypted data.
Use versioned serialization formats.
Make encryption parameters explicit.
Fail securely when authentication or validation fails.
Support large files without loading them entirely into memory.
Maintain backward compatibility between format versions.
Avoid unnecessary exposure of sensitive information.
Prefer secure defaults over excessive configuration.
2. Current Architecture

The project is transitioning toward a src-based Python package layout.

Target Architecture
text
qcryptx/
│
├── pyproject.toml
├── README.md
├── LICENSE
│
├── src/
│   └── qcryptx/
│       │
│       ├── __init__.py
│       ├── api.py
│       │
│       ├── core/
│       │   ├── __init__.py
│       │   ├── engine.py
│       │   ├── interfaces.py
│       │   ├── options.py
│       │   ├── registry.py
│       │   ├── factory.py
│       │   └── exceptions.py
│       │
│       ├── algorithms/
│       │   ├── __init__.py
│       │   ├── symmetric/
│       │   │   ├── aes_gcm.py
│       │   │   └── chacha20_poly1305.py
│       │   │
│       │   ├── asymmetric/
│       │   │   ├── rsa.py
│       │   │   ├── x25519.py
│       │   │   └── ed25519.py
│       │   │
│       │   └── password/
│       │       └── password_cipher.py
│       │
│       ├── key_management/
│       │   ├── __init__.py
│       │   ├── generator.py
│       │   ├── serializer.py
│       │   ├── storage.py
│       │   ├── manager.py
│       │   ├── metadata.py
│       │   ├── vault.py
│       │   ├── rotation.py
│       │   └── fingerprint.py
│       │
│       ├── formats/
│       │   ├── __init__.py
│       │   ├── container.py
│       │   ├── stream_format.py
│       │   ├── header.py
│       │   ├── schema.py
│       │   └── exceptions.py
│       │
│       ├── handlers/
│       │   ├── __init__.py
│       │   ├── text_handler.py
│       │   ├── file_handler.py
│       │   ├── streaming_handler.py
│       │   └── directory_handler.py
│       │
│       └── cli/
│           ├── __init__.py
│           ├── main.py
│           ├── commands/
│           └── utils.py
│
├── tests/
│   ├── test_algorithms.py
│   ├── test_key_management.py
│   ├── test_vault.py
│   ├── test_container.py
│   ├── test_handlers.py
│   ├── test_streaming.py
│   ├── test_engine.py
│   ├── test_api.py
│   └── test_cli.py
│
└── docs/
    ├── architecture.md
    ├── security.md
    ├── formats.md
    └── key_management.md


Note: This is the target architecture, not a claim that every listed module already exists.

The code still needs integration, review and hardening.

3. Implemented Components

Status definitions:

Implemented: Basic implementation exists.
Initial: Prototype exists but needs integration or hardening.
Partial: Only some functionality exists.
Missing: Not implemented.
Review: Requires additional security validation.
3.1 Cryptographic Algorithms
Feature	Implementation	Status
AES-256-GCM	Symmetric encryption	Initial
RSA-3072	RSA key generation	Initial
RSA-OAEP	Hybrid encryption	Initial
Argon2id	Password-based key derivation	Initial
X25519	Key pair generation	Partial
Ed25519	Key pair generation	Partial
ChaCha20-Poly1305	Alternative encryption	Missing
HKDF	Key derivation	Initial
3.2 Key Management
Feature	Status
AES key generation	Implemented
RSA key generation	Implemented
X25519 key generation	Implemented
Ed25519 key generation	Implemented
Private-key serialization	Initial
Public-key serialization	Initial
Encrypted private-key storage	Initial
Key metadata	Initial
Key listing	Initial
Key deletion	Initial
Symmetric key vault storage	Missing
Key rotation	Missing
Key revocation	Missing
Key backup and recovery	Missing
Key lifecycle management	Missing
OS keychain integration	Missing
Key fingerprints	Missing
3.3 Data Formats
Feature	Status
PYCR binary container	Initial
PYCR versioning	Initial
JSON header	Implemented
AES-GCM header authentication	Initial
PYCS streaming format	Initial
Chunk authentication	Initial
Finalization record	Initial
Format migration	Missing
Format specification document	Missing
Independent format review	Missing
3.4 Input/Output Handlers
Feature	Status
Text encryption	Initial
Text decryption	Initial
File encryption	Initial
File decryption	Initial
Password-based file encryption	Initial
Streaming encryption	Initial
Streaming decryption	Initial
RSA streaming encryption	Missing
Directory encryption	Missing
Multiple-file support	Missing
File metadata preservation	Missing
3.5 Encryption Engine

The central engine has now received an initial implementation.

Feature	Status
EncryptionEngine	Initial
EncryptionMode enum	Implemented
EncryptionOptions	Initial
Engine exception hierarchy	Initial
Text encryption orchestration	Initial
Text decryption orchestration	Initial
File encryption orchestration	Initial
File decryption orchestration	Initial
Automatic PYCR/PYCS detection	Initial
Algorithm registry	Missing
Provider factory	Missing
Common provider interfaces	Missing
KeyManager integration	Missing
Vault integration	Missing
3.6 Public Python API
Feature	Status
PyCrypt class	Initial
encrypt_text()	Initial
decrypt_text()	Initial
encrypt_file()	Initial
decrypt_file()	Initial
Streaming option	Initial
Automatic output extension	Initial
Key ID support	Missing
Vault integration	Missing
Context manager support	Missing
Public API documentation	Missing

The public API is currently designed to accept explicit keys and passwords. Integration with the key vault is a separate task.

4. Critical Security Work

These tasks must be addressed before a public production release.

4.1 Cryptographic Architecture
Review all cryptographic implementations.
Establish a common encryption-provider interface.
Establish a common key-provider interface.
Standardize exception handling.
Validate key sizes and key types.
Define supported algorithm policies.
Define cryptographic parameter profiles.
Document nonce-generation requirements.
Document key reuse limitations.
Define algorithm deprecation policies.
Establish domain separation conventions.
Establish cryptographic format versioning rules.
4.2 Symmetric Encryption
AES-256-GCM prototype.
ChaCha20-Poly1305.
Key usage limits.
Nonce lifecycle documentation.
Known-answer tests.
Authentication failure tests.
Cross-version compatibility tests.
Nonce uniqueness policy.
Key lifecycle enforcement.
4.3 Asymmetric Encryption
RSA key generation.
RSA-OAEP hybrid encryption prototype.
Public/private key serialization prototype.
X25519 key agreement.
HKDF-based shared-secret derivation.
Hybrid X25519 encryption.
Ed25519 signing.
Ed25519 signature verification.
Public-key fingerprinting.
Key identity and ownership metadata.
RSA key import/export.
Multiple-recipient encryption.

Important:

X25519 is a key-agreement mechanism, not a direct encryption algorithm.
Ed25519 is for digital signatures, not encryption.
RSA-OAEP should be used to wrap small encryption keys, not bulk file contents.
Hybrid encryption should use authenticated symmetric encryption for the actual data.
4.4 Password Security
Argon2id prototype.
Random salt generation.
Benchmark Argon2id parameters.
Define minimum password requirements.
Secure password input in CLI.
Avoid passwords in command-line arguments.
Prevent passwords from appearing in logs.
Support configurable but bounded KDF profiles.
Add password-protected symmetric-key storage.
Validate stored KDF parameters before resource-intensive processing.
Document password recovery limitations.
4.5 Key Management Security
Protect symmetric keys at rest.
Harden local vault permissions.
Implement transactional key-pair creation.
Implement safe key deletion semantics.
Prevent metadata/key mismatches.
Validate key identifiers.
Add vault integrity checks.
Add backup and recovery.
Add key rotation.
Add key revocation.
Consider OS keychain integration.
Consider hardware-backed key storage.
Define key ownership and lifecycle states.
Prevent accidental key replacement.
Add vault migration support.

Important: File deletion does not guarantee secure erasure on modern filesystems, SSDs or backed-up storage.

5. Container Format Improvements
5.1 PYCR – Standard Container
Magic bytes.
Version identifier.
Header length.
JSON header.
Encryption metadata.
Authenticated header design review.
Strict schema validation.
Header size limits.
Metadata size limits.
Duplicate JSON key rejection.
Unknown field handling policy.
Algorithm identifier registry.
Container specification.
Cross-platform interoperability tests.
Format migration strategy.
Recipient metadata.
Key identifier metadata.
Content type metadata policy.
5.2 PYCS – Streaming Container
Chunked encryption prototype.
Independent chunk authentication prototype.
Chunk ordering metadata.
Finalization record prototype.
Truncation detection prototype.
Independent cryptographic review.
Strict malformed-record validation.
Resource-exhaustion protection.
File-size and chunk-count limits.
Streaming format specification.
Interrupted operation handling.
Cross-platform interoperability tests.
Version migration strategy.
Complete chunk sequencing validation.
Complete trailing-data validation.
Atomic output publication.
Temporary-file cleanup.
Important Architectural Issue

PYCR and PYCS should share common metadata definitions and algorithm identifiers, but remain distinct container formats.

Do not attempt to make the existing in-memory format silently behave like the streaming format.

Streaming security requirement: The format must prevent undetected chunk deletion, duplication, reordering and truncation. Authentication of individual chunks alone is insufficient without authenticated sequencing and finalization.

6. File Handling
Basic file encryption prototype.
Basic file decryption prototype.
Output collision protection review.
Temporary output files.
Atomic output publication.
File permissions handling.
Symlink handling.
Path validation.
Safe output naming.
File metadata preservation.
Directory encryption.
Multiple-file operations.
Recursive directory processing.
Large-file benchmarking.
Interrupted-operation cleanup.
Disk-space checks.
Concurrent operation handling.
File integrity validation.
Safe handling of partial decryption results.
Metadata Policy

Decide which original file attributes should be preserved:

Original filename.
File extension.
File size.
Creation timestamp.
Modification timestamp.
Permissions.

Avoid storing sensitive metadata unnecessarily.

Decryption Output Policy
Never expose unauthenticated plaintext as a completed output file.
Decrypt into a temporary destination.
Publish the final output only after successful authentication and finalization.
Remove temporary output after failure.
Avoid overwriting existing files without explicit authorization.
7. Missing Encryption Features
Recommended Additions
Feature	Priority
ChaCha20-Poly1305	Medium
X25519 hybrid encryption	High
Ed25519 signatures	High
Symmetric key vault storage	Critical
RSA key import/export	High
Public-key fingerprints	Medium
Multiple recipients	Medium
Key rotation	High
Key revocation	High
Directory encryption	Medium
Hardware-backed key storage	Low
OS keychain integration	Medium
Multiple Recipients

Eventually, asymmetric encryption should support encrypting one file for multiple recipients.

Conceptually:

Generate one random file-encryption key.
Encrypt the data once.
Wrap the encryption key separately for each recipient.
Store recipient key entries in the container.
Allow authorized recipients to recover the file-encryption key.

This avoids encrypting the same file separately for every recipient.

8. Encryption Engine

The Encryption Engine has received an initial implementation.

It is responsible for connecting the cryptographic providers, handlers and container formats.

Current Structure
text
core/
├── __init__.py
├── engine.py
├── interfaces.py
├── options.py
├── registry.py
├── factory.py
└── exceptions.py

Responsibilities
Select encryption providers.
Select text or file handlers.
Coordinate key management.
Select container formats.
Handle encryption and decryption.
Validate user input.
Standardize errors.
Detect supported container formats.
Enforce supported algorithm policies.
Current Public API
python
from qcryptx import PyCrypt

crypto = PyCrypt()

encrypted = crypto.encrypt_text(
    "Hello World",
    method="password",
    password="secret",
)

decrypted = crypto.decrypt_text(
    encrypted,
    password="secret",
)

crypto.encrypt_file(
    "document.pdf",
    method="password",
    password="secret",
)

crypto.decrypt_file(
    "document.pdf.pycr",
    password="secret",
)

Remaining Engine Tasks
Initial EncryptionEngine.
EncryptionMode.
EncryptionOptions.
Basic exception hierarchy.
Initial text orchestration.
Initial file orchestration.
Initial streaming orchestration.
Common provider interfaces.
Algorithm registry.
Provider factory.
Automatic provider selection.
KeyManager integration.
Key Vault integration.
Unified container handling.
Configuration validation.
Improved error translation.
Engine unit tests.
API integration tests.

The engine should be the primary interface used by application developers.

9. Public Python API

The PyCrypt class is the public-facing interface.

Current Structure
text
api.py

Intended API
python
from qcryptx import PyCrypt

crypto = PyCrypt()

# Password-based text encryption
encrypted = crypto.encrypt_text(
    "Hello World",
    method="password",
    password="secret",
)

decrypted = crypto.decrypt_text(
    encrypted,
    password="secret",
)

# Symmetric text encryption
encrypted = crypto.encrypt_text(
    "Confidential",
    method="symmetric",
    key=aes_key,
)

# Asymmetric text encryption
encrypted = crypto.encrypt_text(
    "Confidential",
    method="asymmetric",
    public_key=public_key,
)

# File encryption
crypto.encrypt_file(
    "document.pdf",
    method="password",
    password="secret",
)

# Streaming file encryption
crypto.encrypt_file(
    "large_video.mp4",
    method="password",
    password="secret",
    streaming=True,
)

Remaining API Tasks
PyCrypt class prototype.
encrypt_text().
decrypt_text().
encrypt_file().
decrypt_file().
Streaming configuration.
Key ID support.
Vault integration.
Context manager support.
Improved type hints.
Consistent return types.
Public API documentation.
API compatibility policy.
Future API

The intended key-management interface:

python
crypto.encrypt_text(
    "Secret",
    method="symmetric",
    key_id="my-encryption-key",
)


The engine should retrieve the key through KeyManager rather than requiring users to manually load raw key bytes.

10. Symmetric Key Vault

Priority: Critical

This is the next major implementation milestone.

Currently, the engine accepts raw AES keys.

We want an integrated vault that securely stores and manages symmetric keys.

Proposed Structure
text
key_management/
├── generator.py
├── serializer.py
├── storage.py
├── manager.py
├── metadata.py
├── vault.py
├── rotation.py
└── fingerprint.py

Vault Requirements
Secure vault initialization.
Password-protected vault.
Argon2id-based vault key derivation.
Authenticated encryption for stored keys.
AES key storage.
RSA private-key storage.
X25519 private-key storage.
Ed25519 private-key storage.
Public-key storage.
Key IDs.
Key metadata.
Key listing.
Key retrieval.
Key import.
Key export.
Key deletion.
Key rotation.
Backup and recovery.
Vault integrity validation.
Vault versioning.
Vault migration.
Key Metadata

Each key should have metadata such as:

Key ID.
Key type.
Algorithm.
Creation date.
Expiration date, if applicable.
Key status.
Key usage.
Public-key fingerprint, if applicable.

Avoid storing private key material in plaintext metadata.

Intended Usage
python
from qcryptx import PyCrypt

crypto = PyCrypt()

crypto.vault.initialize(
    password="vault-password",
)

key_id = crypto.vault.generate_key(
    algorithm="AES-256-GCM",
)

encrypted = crypto.encrypt_text(
    "Secret message",
    method="symmetric",
    key_id=key_id,
)

decrypted = crypto.decrypt_text(
    encrypted,
    key_id=key_id,
)


The vault must enforce authenticated storage, safe file permissions, atomic updates and appropriate handling of concurrent access.

11. Command-Line Interface

An initial CLI is implemented as the `qcryptx` command using Python's `argparse` module.

It currently supports password, symmetric-key and RSA text/file operations, streaming files, and AES/RSA key generation. Vault management, progress reporting and richer terminal UX remain future work.

Expected Commands
bash
# Encryption
qcryptx encrypt-text "Secret message" --method password
qcryptx encrypt-file document.pdf --method password

# Decryption
qcryptx decrypt-text BASE64_CIPHERTEXT --method password
qcryptx decrypt-file document.pdf.pycr --output restored.pdf --method password

# Directory operations
pycrypt encrypt directory
pycrypt decrypt directory

# Key generation
qcryptx keygen-aes aes.key
qcryptx keygen-rsa private.pem public.pem

qcryptx --help

Additional CLI Requirements
Secure password prompts.
Interactive confirmation.
Progress indicators.
Verbose mode.
Quiet mode.
Meaningful exit codes.
Safe output handling.
Clear error messages.
Configuration management.
Shell completion.
Vault integration.

Never accept passwords as ordinary command-line arguments by default.

12. Testing Strategy

Testing is currently incomplete.

Unit Tests
AES encryption/decryption prototype.
Password encryption/decryption prototype.
RSA encryption/decryption prototype.
Basic key generation.
Basic container encryption/decryption.
Basic text handling.
Basic file handling.
Basic streaming operations.
Initial engine tests.
Additional Tests
Empty input.
Large input.
Unicode text.
Binary files.
Incorrect keys.
Incorrect passwords.
Modified ciphertext.
Modified headers.
Invalid nonce.
Invalid salt.
Invalid metadata.
Truncated containers.
Extra trailing bytes.
Reordered chunks.
Duplicate chunks.
Missing chunks.
Oversized headers.
Invalid JSON.
Duplicate JSON keys.
Malformed Base64.
File permission failures.
Destination collision.
Concurrent operations.
Vault corruption.
Vault password failures.
Key import/export.
Key rotation.
Key revocation.
API integration tests.
Advanced Testing
Property-based testing with Hypothesis.
Fuzz testing.
Known-answer cryptographic test vectors.
Cross-version compatibility tests.
Cross-platform tests.
Memory usage tests.
Performance benchmarks.
Dependency vulnerability scanning.
Static analysis.
Independent security review.
13. Developer Experience
Documentation
Project README.
Installation guide.
Quick-start guide.
Python API documentation.
CLI documentation.
Cryptographic design documentation.
Container format specification.
Key management documentation.
Security limitations.
Threat model.
Migration guide.
Key Vault documentation.
Architecture documentation.
Code Quality
Type hints.
Consistent naming.
Consistent exception hierarchy.
Ruff linting.
MyPy type checking.
Pytest configuration.
Pre-commit hooks.
CI pipeline.
Coverage reporting.
Dependency auditing.
Packaging
pyproject.toml and the qcryptx console entry point are configured.
Build configuration and MIT license metadata are present.
The 0.1.0 wheel builds locally.
Trusted-publisher workflow and first release publication remain to be completed.
Source-distribution verification and dependency pinning policy remain open.
14. Recommended Technology Stack
Component	Technology
Language	Python 3.10+
Cryptography	cryptography
Password derivation	argon2-cffi
CLI	argparse (Python standard library)
Terminal formatting	Not currently used
Testing	pytest
Property testing	Hypothesis
Linting	Ruff
Type checking	MyPy
Documentation	MkDocs
Packaging	setuptools
CI	GitHub Actions
15. Development Roadmap

The following order prioritizes architectural correctness, security and maintainability.

Phase 1 – Stabilize the Foundation

Status: In progress

Review existing algorithms.
Fix key management limitations.
Protect symmetric keys at rest.
Standardize exceptions.
Standardize interfaces.
Validate all container inputs.
Add missing security tests.
Review streaming nonce and key derivation design.
Standardize package imports.
Establish a reliable test baseline.
Phase 2 – Encryption Engine

Status: Initial implementation

Implement EncryptionEngine.
Implement EncryptionMode.
Implement EncryptionOptions.
Implement basic provider orchestration.
Implement unified encryption API prototype.
Implement unified decryption API prototype.
Implement algorithm registry.
Implement provider interfaces.
Implement handler selection.
Implement provider factory.
Integrate KeyManager.
Integrate Key Vault.
Complete engine tests.
Phase 3 – Symmetric Key Vault

Status: Not started

Design vault storage format.
Implement vault initialization.
Implement password-based vault unlocking.
Implement authenticated key storage.
Implement symmetric key generation and storage.
Implement key IDs.
Implement key retrieval.
Implement key listing.
Implement key import/export.
Implement key deletion.
Implement key rotation.
Implement backup and recovery.
Integrate vault with EncryptionEngine.
Add vault security tests.
Phase 4 – Advanced Cryptography

Status: Partial

Implement X25519 hybrid encryption.
Implement Ed25519 signatures.
Implement signature verification.
Implement ChaCha20-Poly1305.
Implement public-key fingerprints.
Implement multiple recipients.
Implement key revocation.
Complete RSA import/export.
Phase 5 – Container and File Hardening

Status: In progress

Complete PYCR validation.
Complete PYCS validation.
Harden streaming encryption.
Harden streaming decryption.
Implement authenticated chunk sequencing.
Implement asymmetric streaming.
Add directory encryption.
Add multi-file operations.
Add file metadata policies.
Implement atomic output publication.
Add interrupted-operation cleanup.
Document container formats.
Phase 6 – CLI

Status: Initial implementation complete; additional features remain

Expand key management commands and add vault commands.
Add progress indicators and richer terminal output.
Expand CLI tests and documentation.
Phase 7 – Production Readiness

Status: Not started

Complete test suite.
Fuzz test binary formats.
Benchmark algorithms.
Perform security review.
Document threat model.
Document format specifications.
CI workflow is configured; validate it on GitHub Actions.
Trusted-publisher workflow is being prepared for qcryptx 0.1.0.
Verify the wheel and source distribution on supported platforms.
Publish the initial release after CI and repository publisher settings are verified.
16. Definition of Done

PyCrypt should not be considered production-ready until:

All supported algorithms use established cryptographic implementations.
Key material is protected at rest.
Nonce and key lifecycle requirements are documented and enforced.
Every encrypted payload is authenticated.
Container parsing is strictly validated.
Streaming encryption detects truncation, reordering and modification.
Decryption never publishes unauthenticated output.
Sensitive data is not exposed through logs or CLI arguments.
All supported workflows have automated tests.
The binary formats have documented specifications.
The project has undergone an independent security review.
The security limitations and threat model are publicly documented.
Key storage, rotation and recovery are properly implemented.
The public API has stable documented behavior.
Packaging and installation have been tested.
17. Immediate Next Steps

Our next implementation tasks should be:

Order	Task	Priority
1	Review and stabilize existing Encryption Engine	High
2	Standardize provider interfaces	High
3	Implement Symmetric Key Vault	Critical
4	Integrate KeyManager with EncryptionEngine	Critical
5	Harden PYCR and PYCS formats	Critical
6	Implement X25519 hybrid encryption	High
7	Implement Ed25519 signatures	High
8	Implement key rotation and revocation	High
9	Publish qcryptx 0.1.0 through the trusted publisher	High
10	Production testing and independent security review	Critical
Immediate Next Milestone: Symmetric Key Vault

The next development milestone is a password-protected local Key Vault.

It should support:

Vault initialization.
Vault unlocking and locking.
AES key generation.
Secure symmetric-key storage.
Key IDs.
Key listing.
Key retrieval.
Key import/export.
Key deletion.
Key metadata.
Vault integrity validation.

Once completed, the Encryption Engine should be able to encrypt and decrypt using key IDs instead of requiring raw AES key bytes.

18. Project Philosophy

PyCrypt should prioritize security, simplicity and extensibility over the number of supported algorithms.

A small number of well-implemented, well-tested cryptographic features is more valuable than a large collection of poorly integrated algorithms.

The goal is to create a reusable Python encryption library with a clean developer experience, strong cryptographic foundations and a maintainable architecture.

Security first. Modularity second. Convenience third.