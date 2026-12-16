# Early Design Notes

> Historical planning notes for QCryptX. These recommendations are not a specification and do not imply that a feature is implemented or security-reviewed. See the [current status](CURRENT_STATUS.md) and [roadmap](ROADMAP.md) for the actual project state.

## Design principles

- Use established cryptographic libraries; do not implement primitives directly.
- Keep algorithms, key management, formats, handlers, and user interfaces separated.
- Authenticate encrypted content and relevant metadata.
- Use secure defaults and explicit format versions.
- Avoid loading large files entirely into memory.
- Document compatibility and migration behavior before changing formats.

## Algorithm choices to evaluate

| Use case | Candidate | Notes |
| --- | --- | --- |
| Authenticated symmetric encryption | AES-256-GCM | Current primary implementation; enforce unique nonces per key. |
| Alternative authenticated encryption | ChaCha20-Poly1305 | Consider only when a clear compatibility/performance need exists. |
| Password-based encryption | Argon2id followed by AES-GCM | Store salt and validated KDF parameters with ciphertext. |
| Public-key encryption | RSA-OAEP wrapping a random AES key | Hybrid encryption avoids RSA plaintext-size limits. |
| Key agreement | X25519 with a reviewed KDF and AEAD protocol | Key generation exists; hybrid protocol is not integrated. |
| Digital signatures | Ed25519 | Key generation exists; signing API is not implemented. |

## Password-encryption workflow

1. Generate a cryptographically random salt.
2. Derive a fixed-size key using Argon2id with explicit, validated parameters.
3. Generate a unique nonce for AES-GCM.
4. Authenticate the format header as associated data.
5. Store the salt, nonce, KDF parameters, and ciphertext in a versioned container.

Never store the password in the container. A wrong password or modified payload must fail authentication without publishing partial plaintext.

## Hybrid public-key workflow

1. Generate a random data-encryption key.
2. Encrypt the data with an authenticated symmetric cipher.
3. Wrap the data key for the recipient using an established public-key construction.
4. Store the wrapped key and authenticated metadata with the ciphertext.
5. Require the private key to recover the data key during decryption.

The current RSA provider uses this general pattern. X25519 requires a carefully specified key-agreement protocol and is not interchangeable with RSA encryption.

## Large-file workflow

Streaming encryption should process bounded chunks rather than buffering the entire file. Each record should bind its index, declared length, and format context to the authentication tag. The stream should have an authenticated final record that confirms chunk count and total plaintext length.

Write decrypted data to a temporary file and publish it only after every chunk and the final record have been verified. Tests should include truncation, reordering, tampering, malformed lengths, trailing data, and output collision behavior.

## Key-management responsibilities

A future vault should address:

- Generation, import, export, storage, and retrieval of symmetric and asymmetric keys.
- Password-protected storage using authenticated encryption and a documented KDF policy.
- Key identifiers, metadata, fingerprints, rotation, revocation, backup, and recovery.
- Restrictive file permissions and a clear deletion policy.
- Optional OS keychain integration.

Key management remains separate from the public encryption engine and needs further integration.

## Container design checklist

A format specification should define:

- Magic bytes, version, header encoding, field types, and maximum sizes.
- Supported algorithms, modes, and KDF parameters.
- Nonce and key derivation rules, including per-file key separation.
- Exact associated-data coverage and authentication behavior.
- Record ordering, truncation detection, and finalization semantics for streams.
- Error behavior, compatibility guarantees, and migration strategy.

## Current package outline

```text
src/qcryptx/
├── api.py
├── cli.py
├── core/
├── algorithms/
├── formats/
├── handlers/
├── key_management/
└── utils/
```

The terminal interface is available as `qcryptx`; its commands are documented in the [README](README.md#terminal-usage).
