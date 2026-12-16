QCryptX
A Modular Python Encryption Toolkit

QCryptX is an open-source Python toolkit for encrypting text and files using symmetric, asymmetric and password-based cryptography. Its public Python API is `PyCrypt`.

Designed with modularity, simplicity and security in mind, QCryptX aims to bring multiple encryption methods together behind one consistent Python API.

Development Status: Early prototype. Not production-ready. Use for experimentation and development only.
Features
Symmetric Encryption – AES-256-GCM.
Asymmetric Encryption – RSA-based hybrid encryption.
Password-Based Encryption – Argon2id key derivation.
File Encryption – Encrypt and decrypt files.
Text Encryption – Simple string encryption and decryption.
Streaming Encryption – Initial support for large files.
Key Management – Key generation, serialization and storage.
Custom Containers – Versioned PYCR and PYCS encrypted formats.
Modular Architecture – Designed to be extensible.
Quick Start
bash
git clone <repository-url>
cd <repository-directory>

python -m venv .venv

# Activate your environment, then:
pip install -e .
qcryptx --help

# After qcryptx 0.1.0 is published:
python -m pip install qcryptx

Encrypt Text
python
from qcryptx import PyCrypt

crypto = PyCrypt()

encrypted = crypto.encrypt_text(
    "Hello, PyCrypt!",
    method="password",
    password="my-secret-password",
)

decrypted = crypto.decrypt_text(
    encrypted,
    password="my-secret-password",
)

print(decrypted)

Terminal Usage
--------------

The installed `qcryptx` command provides text/file encryption, AES key generation, and RSA key-pair generation. Passwords are requested interactively rather than passed as command-line arguments.

```sh
qcryptx encrypt-text "Hello from qcryptx!" --method password
qcryptx decrypt-text BASE64_CIPHERTEXT --method password

qcryptx keygen-aes aes.key
qcryptx encrypt-file document.pdf --method symmetric --key-file aes.key
qcryptx decrypt-file document.pdf.pycr --output restored-document.pdf --method symmetric --key-file aes.key

qcryptx encrypt-file large_video.mp4 --method password --streaming
qcryptx decrypt-file large_video.mp4.pycs --output restored-video.mp4 --method password
```

Text ciphertext is printed as Base64. File encryption defaults to `.pycr`; streaming encryption defaults to `.pycs`. Decryption detects the container format automatically. Use `qcryptx --help` or `qcryptx <command> --help` for all options.

Encrypt Files
python
crypto.encrypt_file(
    input_path="document.pdf",
    output_path="document.pdf.pycr",
    method="password",
    password="my-secret-password",
)


API examples reflect the current prototype and may change during development.

Architecture

QCryptX is built around independent, modular components:

text
qcryptx/
├── core/            # Encryption engine and interfaces
├── algorithms/      # Symmetric, asymmetric and password encryption
├── key_management/  # Key generation and storage
├── formats/         # PYCR and PYCS containers
├── handlers/        # Text, file and streaming handlers
└── cli.py           # Command-line interface


The goal is to keep cryptographic algorithms, key management, data formats and input/output handling independent and maintainable.

Technology
Python 3.10+
cryptography
Argon2id
pytest
Roadmap
Stabilize the Encryption Engine.
Implement a secure Symmetric Key Vault.
Integrate centralized key management.
Add X25519 hybrid encryption.
Add Ed25519 digital signatures.
Harden streaming encryption.
Add directory encryption.
Expand and stabilize the CLI.
Complete automated security testing.
Documentation
Current Status
Development Summary
Project Roadmap
Security Notice

QCryptX is currently an experimental project.

It has not undergone an independent security audit and should not be used to protect sensitive or production data.

Cryptographic implementations, key management and custom container formats are still under development.

Contributing

Contributions, suggestions and feedback are welcome.

If you're interested in cryptography, Python development or security engineering, feel free to explore the project and contribute.

License

See LICENSE for details.

Usage examples are available in the [examples directory](examples/README.md).

<p align="center"> <b>QCryptX — Security first. Modularity second. Convenience third.</b> </p>