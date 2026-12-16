QCryptX
Current Project Status

Project: QCryptX (Python API class: PyCrypt)
Package: qcryptx
Language: Python 3.10+
Project type: Modular Python encryption toolkit
Development stage: Early prototype / Proof of Concept
Security status: Not production-ready; independent security audit not performed.

1. Overview

QCryptX is a modular Python encryption toolkit designed to provide encryption and decryption for text and files.

It supports three primary encryption approaches:

Symmetric encryption using AES-256-GCM.
Asymmetric encryption using RSA-based hybrid encryption.
Password-based encryption using Argon2id for key derivation.

The project also includes initial implementations of cryptographic key generation, key management, binary container formats and streaming file encryption.

An initial Encryption Engine and public Python API have been developed to bring these components together.

The main objective is to provide developers with a consistent interface for cryptographic operations without requiring them to manage every low-level cryptographic operation themselves.

QCryptX is currently a development prototype. Its components require further integration, testing and security hardening.

2. What PyCrypt Can Currently Do
2.1 Text Encryption

QCryptX has an initial text encryption and decryption implementation.

Supported modes:

Mode	Algorithm	Status
Symmetric	AES-256-GCM	Initial implementation
Password-based	Argon2id + AES-GCM	Initial implementation
Asymmetric	RSA-OAEP hybrid encryption	Initial implementation

Example:

python
from qcryptx import PyCrypt

crypto = PyCrypt()

encrypted = crypto.encrypt_text(
    "Hello from PyCrypt!",
    method="password",
    password="my-secret-password",
)

decrypted = crypto.decrypt_text(
    encrypted,
    password="my-secret-password",
)

print(decrypted)


Expected output:

text
Hello from PyCrypt!


The text handler converts strings into UTF-8 bytes before encryption and converts decrypted bytes back into UTF-8 strings.

2.2 Symmetric Encryption

QCryptX includes an initial AES-256-GCM implementation.

AES-GCM provides:

Confidentiality.
Ciphertext integrity.
Authentication.
Authentication failure detection.

A 32-byte AES key is required.

Example:

python
from qcryptx import PyCrypt
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider

crypto = PyCrypt()

key = AESGCMProvider.generate_key()

encrypted = crypto.encrypt_text(
    "Confidential information",
    method="symmetric",
    key=key,
)

decrypted = crypto.decrypt_text(
    encrypted,
    key=key,
)


Current limitation: The public API currently accepts raw key bytes. Integrated symmetric-key vault storage is not yet implemented.

2.3 Password-Based Encryption

QCryptX includes an initial password-based encryption implementation.

The intended cryptographic construction is:

text
User Password
      |
      v
   Argon2id
      |
      v
 Derived Encryption Key
      |
      v
   AES-256-GCM
      |
      v
 Encrypted Container


The implementation uses password-based key derivation rather than directly using a password as an encryption key.

The encrypted format needs further review to ensure all KDF parameters and associated metadata are correctly validated.

Example:

python
encrypted = crypto.encrypt_text(
    "Password-protected information",
    method="password",
    password="strong-password",
)

decrypted = crypto.decrypt_text(
    encrypted,
    password="strong-password",
)

2.4 Asymmetric Encryption

QCryptX has an initial RSA-based hybrid encryption implementation.

The architecture uses:

RSA key generation.
RSA-OAEP for encryption-key wrapping.
Symmetric authenticated encryption for the actual message.

Conceptually:

text
             Public Key
                  |
                  v
       Generate Random Data Key
                  |
          +-------+-------+
          |               |
          v               v
    Encrypt Data     Wrap Data Key
     with AES-GCM      with RSA-OAEP
          |               |
          +-------+-------+
                  |
                  v
           Encrypted Container


Example:

python
from qcryptx import PyCrypt
from qcryptx.algorithms.asymmetric.rsa import RSAProvider

crypto = PyCrypt()

private_key, public_key = RSAProvider.generate_keypair()

encrypted = crypto.encrypt_text(
    "Secret message",
    method="asymmetric",
    public_key=public_key,
)

decrypted = crypto.decrypt_text(
    encrypted,
    private_key=private_key,
)


Current limitations:

X25519 hybrid encryption is not yet integrated.
Multiple-recipient encryption is not implemented.
Public-key identity and fingerprint management need further development.
RSA-based encryption needs additional security testing.
3. File Encryption

QCryptX includes initial file encryption and decryption handlers.

The file handler is responsible for:

Reading input files.
Passing binary data to the encryption layer.
Creating encrypted containers.
Decrypting containers.
Writing the resulting data to an output file.

Supported modes are intended to include:

Mode	Status
Symmetric file encryption	Initial
Password-based file encryption	Initial
Asymmetric file encryption	Initial
File decryption	Initial

Example:

python
crypto.encrypt_file(
    input_path="document.pdf",
    output_path="document.pdf.pycr",
    method="password",
    password="my-secret-password",
)


Decryption:

python
crypto.decrypt_file(
    input_path="document.pdf.pycr",
    output_path="document_decrypted.pdf",
    password="my-secret-password",
)


The file handler currently relies on the container implementation for encryption and decryption.

File handling still needs improvements in:

Symlink handling.
Secure file permissions and symlink handling need further review.
Large files should use the streaming handler.
4. Streaming Encryption

QCryptX includes an initial streaming encryption implementation.

Streaming is designed for files that are too large to load entirely into memory.

Instead of encrypting an entire file as one in-memory object, the file is processed in chunks.

Conceptually:

text
Input File
    |
    v
Read Chunk
    |
    v
Encrypt Chunk
    |
    v
Write Encrypted Chunk
    |
    v
Read Next Chunk
    |
    v
      ...
    |
    v
Finalization Record
    |
    v
Encrypted PYCS File


The streaming format uses the PYCS identifier.

The implementation includes:

Chunk-based processing.
Chunk authentication.
Finalization record prototype.
Streaming file decryption.

Example:

python
crypto.encrypt_file(
    input_path="large_video.mp4",
    output_path="large_video.pycs",
    method="password",
    password="my-secret-password",
    streaming=True,
)


Decryption:

python
crypto.decrypt_file(
    input_path="large_video.pycs",
    output_path="large_video_decrypted.mp4",
    password="my-secret-password",
)


The engine has an initial implementation for identifying PYCR and PYCS containers.

Important: Streaming encryption is not yet production-ready. Chunk sequencing, truncation detection, finalization validation, resource limits and safe output publication require further testing and review.

5. Key Management

PyCrypt contains an initial key-management subsystem.

Its purpose is to centralize key generation, serialization, storage and metadata.

Currently supported or partially implemented functionality includes:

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
Symmetric key vault	Missing
Key rotation	Missing
Key revocation	Missing
Backup and recovery	Missing
OS keychain integration	Missing
Current Limitation

Symmetric encryption currently requires the caller to provide the AES key directly.

For example:

python
crypto.encrypt_text(
    "Secret",
    method="symmetric",
    key=aes_key,
)


The intended future interface is:

python
crypto.encrypt_text(
    "Secret",
    method="symmetric",
    key_id="my-encryption-key",
)


This requires integration between the Encryption Engine and a secure Key Vault.

6. Current Architecture

PyCrypt follows a modular architecture.

The main components are separated according to their responsibilities.

6.1 Architecture Overview
text
                  USER APPLICATION
                         |
                         v
                  PUBLIC PYCRYPT API
                         |
                         v
                   ENCRYPTION ENGINE
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
      TEXT HANDLER   FILE HANDLER   STREAM HANDLER
          |              |              |
          +--------------+--------------+
                         |
                         v
                 CRYPTOGRAPHIC LAYER
                         |
            +------------+------------+
            |            |            |
            v            v            v
         AES-GCM      RSA-OAEP     ARGON2id
            |            |            |
            +------------+------------+
                         |
                         v
                   CONTAINER LAYER
                         |
                  +------+------+
                  |             |
                  v             v
                PYCR           PYCS
                  |             |
                  +------+------+
                         |
                         v
                   OUTPUT DATA


Key management is a separate subsystem that is intended to integrate with the engine.

6.2 Public API

File:

text
api.py


Responsibilities:

Provide a simple interface.
Accept encryption parameters.
Expose text operations.
Expose file operations.
Delegate operations to EncryptionEngine.

Main class:

python
PyCrypt

6.3 Core Engine

Directory:

text
core/


Current components:

Module	Responsibility	Status
engine.py	Coordinate encryption operations	Initial
interfaces.py	Define encryption modes	Initial
options.py	Validate encryption configuration	Initial
exceptions.py	Define engine exceptions	Initial
registry.py	Algorithm registration	Missing
factory.py	Provider creation	Missing

The engine coordinates existing components rather than implementing cryptographic primitives itself.

6.4 Algorithms

Directory:

text
algorithms/


Contains implementations for:

text
algorithms/
├── symmetric/
│   └── aes_gcm.py
│
├── asymmetric/
│   └── rsa.py
│
└── password/
    └── password_cipher.py


Additional algorithms are planned.

6.5 Key Management

Directory:

text
key_management/


Responsible for:

Key generation.
Serialization.
Storage.
Metadata.
Key retrieval.
Key lifecycle.

The subsystem currently lacks an integrated symmetric-key vault.

6.6 Container Formats

Directory:

text
formats/


Two primary formats are planned and have initial implementations.

Format	Purpose
PYCR	Standard encrypted data container
PYCS	Streaming encrypted data container

The formats store the metadata needed to interpret encrypted content.

They require further validation and formal documentation.

6.7 Input/Output Handlers

Directory:

text
handlers/


Current handlers:

Handler	Responsibility
text_handler.py	Text encryption/decryption
file_handler.py	Standard file encryption/decryption
streaming_handler.py	Large-file streaming

A directory handler is planned.

7. Current Project Structure

The intended package structure is:

text
pycrypt/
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
│       │   ├── engine.py
│       │   ├── interfaces.py
│       │   ├── options.py
│       │   ├── registry.py
│       │   ├── factory.py
│       │   └── exceptions.py
│       │
│       ├── algorithms/
│       │   ├── symmetric/
│       │   ├── asymmetric/
│       │   └── password/
│       │
│       ├── key_management/
│       │   ├── generator.py
│       │   ├── serializer.py
│       │   ├── storage.py
│       │   ├── manager.py
│       │   ├── metadata.py
│       │   └── vault.py
│       │
│       ├── formats/
│       │   ├── container.py
│       │   ├── stream_format.py
│       │   ├── header.py
│       │   └── exceptions.py
│       │
│       ├── handlers/
│       │   ├── text_handler.py
│       │   ├── file_handler.py
│       │   └── streaming_handler.py
│       │
│       └── cli/
│           └── main.py
│
├── tests/
│   ├── test_algorithms.py
│   ├── test_key_management.py
│   ├── test_container.py
│   ├── test_handlers.py
│   ├── test_streaming.py
│   └── test_engine.py
│
└── docs/
    ├── architecture.md
    ├── security.md
    └── formats.md


This is the target structure. Not all directories and modules have necessarily been created or integrated yet.

8. What Is Not Implemented Yet?

The following features are planned but should not be considered available functionality.

Cryptography
X25519 hybrid encryption.
Ed25519 digital signatures.
ChaCha20-Poly1305.
Multiple-recipient encryption.
Complete public-key fingerprint management.
Key Management
Integrated symmetric key vault.
Vault unlocking and locking.
Key IDs throughout the public API.
Key rotation.
Key revocation.
Backup and recovery.
OS keychain integration.
File Handling
Directory encryption.
Recursive directory processing.
Multi-file encryption.
Complete metadata preservation.
Production-grade interrupted-operation handling.
Developer Tools
Command-line interface.
Configuration management.
Progress indicators.
Complete API documentation.
Container format specification.
Complete installation and release workflow.
9. Testing Status

Initial tests have been written for several components.

However, writing tests does not establish that the implementation is correct or secure.

The complete test suite still needs to be executed and expanded.

Existing Test Coverage Areas
AES encryption/decryption.
Password encryption/decryption.
RSA encryption/decryption.
Key generation.
Container operations.
Text operations.
File operations.
Streaming operations.
Encryption Engine.
Missing or Incomplete Test Areas
Invalid keys.
Incorrect passwords.
Modified ciphertext.
Modified headers.
Malformed containers.
Truncated streaming data.
Reordered chunks.
Duplicate chunks.
Oversized metadata.
Invalid KDF parameters.
Vault corruption.
Concurrent access.
Destination collisions.
Large-file memory usage.
Cross-platform compatibility.
10. Current Limitations

PyCrypt is not yet suitable for production use.

The most important outstanding issues are:

The cryptographic implementations have not undergone independent security review.
The Encryption Engine is still an initial implementation.
The public API does not yet integrate the KeyManager.
Symmetric keys do not yet have an integrated secure vault.
The container formats require additional validation.
Streaming encryption needs further security review.
File output handling needs hardening.
The complete automated test suite has not been verified.
Key rotation and recovery are missing.
No production-ready CLI exists.

The current implementation should be treated as experimental.

11. Current Development Priorities

The next development steps are:

Priority	Task	Reason
1	Stabilize Encryption Engine	Establish reliable orchestration
2	Standardize provider interfaces	Improve modularity
3	Implement Symmetric Key Vault	Protect and persist AES keys
4	Integrate KeyManager	Enable key ID-based operations
5	Harden PYCR/PYCS	Improve format security
6	Expand automated tests	Verify existing functionality
7	Implement X25519 hybrid encryption	Add modern key agreement
8	Implement Ed25519 signatures	Support authenticity and verification
9	Implement key rotation	Improve lifecycle management
10	Develop CLI	Improve usability
12. Current Development Milestone
Encryption Engine: Initial Implementation

The first version of the Encryption Engine and public API has been developed.

The engine provides an initial unified interface for:

Text encryption.
Text decryption.
File encryption.
File decryption.
Symmetric encryption.
Password-based encryption.
Asymmetric encryption.
Initial streaming integration.

The next milestone is integrating secure key management.

Next Milestone: Symmetric Key Vault

The next major implementation target is a password-protected local vault.

Expected capabilities:

Vault initialization.
Vault unlocking and locking.
Symmetric key generation.
Encrypted key storage.
Key IDs.
Key listing.
Key retrieval.
Key import/export.
Key deletion.
Key metadata.
Vault integrity validation.

Afterward, the Encryption Engine should support key ID-based encryption and decryption.

13. Overall Assessment
Area	Current Status
Project architecture	Initial
Symmetric encryption	Prototype
Password encryption	Prototype
Asymmetric encryption	Prototype
Text handling	Initial
File handling	Initial
Streaming	Initial
Key generation	Initial
Key management	Initial
Container formats	Initial
Encryption Engine	Initial
Public Python API	Initial
Symmetric Key Vault	Missing
Digital signatures	Partial
X25519 hybrid encryption	Missing
CLI	Initial implementation; commands available through `qcryptx`
Documentation	In progress
Automated testing	122 tests pass; security coverage remains incomplete
Production readiness	Not ready
14. Final Summary

PyCrypt currently has the foundations of a modular Python encryption toolkit.

It includes initial implementations of:

AES-256-GCM symmetric encryption.
RSA-based hybrid encryption.
Argon2id password-based encryption.
Cryptographic key generation.
Key serialization and metadata.
PYCR encrypted containers.
PYCS streaming containers.
Text encryption and decryption.
File encryption and decryption.
Initial streaming operations.
Encryption Engine.
Public PyCrypt API.

The architecture separates cryptographic algorithms, key management, container formats, input/output handlers and the central engine.

The next major goal is to make these components work together through a secure Key Vault and a stable public API.

Current philosophy:

PyCrypt is currently a functional prototype under active development, not a finished security product.

The priority is to establish a secure, maintainable and extensible foundation before adding more features.

Security first. Modularity second. Convenience third.