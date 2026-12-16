# QCryptX

A modular Python toolkit for password-based, symmetric, and asymmetric encryption. The package is `qcryptx`; its Python API class is `PyCrypt`.

[![PyPI version](https://img.shields.io/pypi/v/qcryptx.svg?color=orange)](https://pypi.org/project/qcryptx/)
[![Tests](https://github.com/bcozmen/qcryptx/actions/workflows/ci.yml/badge.svg)](https://github.com/bcozmen/qcryptx/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/bcozmen/qcryptx)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-README-blue)](https://github.com/bcozmen/qcryptx#documentation)
[![Downloads](https://static.pepy.tech/badge/deeppy-ai)](https://pepy.tech/projects/deeppy-ai)

> **Security notice:** QCryptX is an experimental prototype and has not undergone an independent security audit. Do not rely on it to protect sensitive or production data.

## Features

- AES-256-GCM symmetric encryption.
- RSA-OAEP hybrid encryption.
- Password-based encryption using Argon2id and AES-GCM.
- PYCR containers for text and regular file operations.
- PYCS chunked streaming format for large files.
- A terminal command, `qcryptx`, and a Python API.
- Initial key generation and key-management utilities.

## Install

Install from PyPI:

```sh
python -m pip install qcryptx
qcryptx --help
```

For local development from a checkout:

```sh
git clone https://github.com/bcozmen/qcryptx.git
cd qcryptx
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -e ".[test]"
qcryptx --help
```

## Python API

```python
from qcryptx import PyCrypt

crypto = PyCrypt()

encrypted = crypto.encrypt_text(
    "Hello from QCryptX!",
    method="password",
    password="my-secret-password",
)
plaintext = crypto.decrypt_text(encrypted, password="my-secret-password")
print(plaintext)
```

The API also supports symmetric and asymmetric encryption. See the [examples directory](examples/README.md) for runnable scripts.

## Terminal usage

The CLI prompts for passwords so they are not included in shell arguments. Text ciphertext is printed as Base64.

```sh
# Password-based text encryption/decryption
qcryptx encrypt-text "Hello from QCryptX!" --method password
qcryptx decrypt-text BASE64_CIPHERTEXT --method password

# Generate and use an AES key
qcryptx keygen-aes aes.key
qcryptx encrypt-file document.pdf --method symmetric --key-file aes.key
qcryptx decrypt-file document.pdf.pycr --output restored-document.pdf --method symmetric --key-file aes.key

# Stream a large file; PYCS is detected automatically when decrypting
qcryptx encrypt-file large_video.mp4 --method password --streaming
qcryptx decrypt-file large_video.mp4.pycs --output restored-video.mp4 --method password
```

Regular encrypted files use the `.pycr` extension by default. Streaming files use `.pycs`. Decryption refuses to overwrite an existing output file; specify `--output` when the default would collide with the original input.

## Development and tests

```sh
python -m pip install -e ".[test]"
python -m pytest -q
```

GitHub Actions runs the test suite on Python 3.10–3.13 and builds the release wheel.

## Documentation

- [Runnable examples](examples/README.md)
- [Current project status](CURRENT_STATUS.md)
- [Concise status summary](CURRENT_STATUS_SUMMARY.md)
- [Roadmap and technical backlog](ROADMAP.md)
- [Initial design notes](idea.md)

## Project status

QCryptX is an early prototype. Tests cover implemented workflows but do not constitute a security audit. Key-vault integration, format hardening, backwards-compatible format migration, broader fuzz/property testing, and independent security review remain open work.

## License

QCryptX is distributed under the MIT License. See [LICENSE](LICENSE).
