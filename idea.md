pycrypt_toolkit/
│
├── pyproject.toml
├── README.md
├── LICENSE
│
├── src/
│   └── pycrypt_toolkit/
│       │
│       ├── __init__.py
│       ├── config.py
│       ├── exceptions.py
│       │
│       ├── core/
│       │   ├── engine.py
│       │   ├── factory.py
│       │   └── interfaces.py
│       │
│       ├── algorithms/
│       │   ├── symmetric/
│       │   │   ├── aes_gcm.py
│       │   │   └── chacha20.py
│       │   │
│       │   ├── asymmetric/
│       │   │   ├── rsa.py
│       │   │   └── x25519.py
│       │   │
│       │   └── password/
│       │       ├── argon2.py
│       │       └── password_cipher.py
│       │
│       ├── key_management/
│       │   ├── manager.py
│       │   ├── generator.py
│       │   ├── storage.py
│       │   ├── importer.py
│       │   └── exporter.py
│       │
│       ├── handlers/
│       │   ├── text_handler.py
│       │   ├── file_handler.py
│       │   └── stream_handler.py
│       │
│       ├── formats/
│       │   ├── container.py
│       │   └── serialization.py
│       │
│       ├── cli/
│       │   ├── main.py
│       │   └── commands.py
│       │
│       └── utils/
│           ├── encoding.py
│           └── validation.py
│
└── tests/
    ├── test_symmetric.py
    ├── test_asymmetric.py
    ├── test_password.py
    ├── test_key_management.py
    ├── test_text.py
    └── test_files.py


                  USER INTERFACE
                        |
              +---------+---------+
              |                   |
            CLI                 Python API
              |                   |
              +---------+---------+
                        |
                  CORE ENGINE
                        |
          +-------------+-------------+
          |             |             |
       Symmetric     Asymmetric    Password
       Encryption    Encryption    Encryption
          |             |             |
          +-------------+-------------+
                        |
                  KEY MANAGEMENT
                        |
          +-------------+-------------+
          |             |             |
       Key Gen       Key Storage   Key Import/
                                    Export
                        |
                   DATA HANDLING
                        |
              +---------+---------+
              |                   |
           Text I/O             File I/O
              |                   |
              +---------+---------+
                        |
                 CRYPTOGRAPHIC
                   PROVIDERS
                        |
              Python Cryptography
                 Argon2id


For your Python encryption toolkit, I would recommend building it as a modular cryptographic library with a CLI interface, supporting both text and file encryption.

The key architectural decision is to separate:

    Cryptographic algorithms.
    Key generation and management.
    Encryption/decryption workflows.
    Input/output handling.
    User interfaces (CLI initially, potentially GUI or API later).

This makes the toolkit extensible, maintainable, and easier to test.
1. Core features

I'd divide the project into five main modules.
A. Symmetric encryption

Symmetric encryption uses the same secret key for encryption and decryption.

Recommended algorithms:
Algorithm	Purpose	Recommendation
AES-256-GCM	Authenticated encryption	Primary choice
ChaCha20-Poly1305	Authenticated encryption	Alternative
AES-256-CBC	Legacy compatibility	Optional, not default

For your initial implementation, prioritize:

    AES-256-GCM.
    Random nonce generation.
    Authentication tag verification.
    Secure key generation.
    Text and file support.

Avoid implementing cryptographic primitives yourself. Use established libraries.
B. Asymmetric encryption

Asymmetric encryption uses a public/private key pair.

    Public key: Used to encrypt data or verify signatures.
    Private key: Used to decrypt data or create signatures.

Recommended algorithms:
Algorithm	Purpose
RSA-OAEP (3072-bit)	Encryption/key wrapping
Ed25519	Digital signatures
X25519	Key exchange

An important distinction: RSA and X25519 are not interchangeable.

For your toolkit, I recommend implementing a hybrid encryption system:

    Generate a random AES-256 data-encryption key (DEK).
    Encrypt the text or file using AES-256-GCM.
    Encrypt (wrap) the DEK using the recipient's public key.
    Store the encrypted DEK alongside the ciphertext.
    During decryption, use the private key to recover the DEK.

This allows you to encrypt files of practically any size without trying to encrypt the entire file with RSA.
C. Password-based encryption

This allows users to encrypt data using a password instead of managing encryption keys manually.

Recommended workflow:

    User provides a password.
    Generate a random salt.
    Derive a 256-bit encryption key using Argon2id.
    Encrypt data using AES-256-GCM.
    Store the salt and required KDF parameters alongside the ciphertext.

Recommended components:
Component	Choice
Key derivation	Argon2id
Salt	Random, 16+ bytes
Encryption	AES-256-GCM
Key length	256 bits
Nonce	Random, 12 bytes

Never store the user's password in the encrypted output.
2. Key management

Since your toolkit includes both symmetric and asymmetric encryption, key management should be a first-class component rather than something implemented separately inside each algorithm.

I'd create a dedicated KeyManager module.
Responsibilities

    Generate symmetric keys.
    Generate RSA key pairs.
    Generate X25519 key pairs.
    Import/export keys.
    Encrypt private keys with a password.
    Load and save keys.
    Manage key identifiers.
    Support key rotation.
    Delete keys securely where possible.

Key storage formats
Format	Purpose
PEM	Asymmetric keys
DER	Binary key representation
PKCS#8	Private key storage
Raw	Symmetric keys
JSON	Key metadata

For private key storage, use encrypted PKCS#8 with a password-based KDF.

For key storage, consider:

    Local encrypted key vault.
    OS keychain/keyring integration.
    Environment variables for externally managed secrets.
    In-memory keys for temporary operations.

Important: Never store plaintext private keys or symmetric keys in your configuration files.
3. Text and file handling

I recommend implementing a common encryption interface that supports different input types.

For example:
python

encrypt(
    data,
    method="symmetric",
    password=None,
    public_key=None
)

decrypt(
    data,
    method="symmetric",
    password=None,
    private_key=None
)

However, internally, separate text and file handling.
Text encryption

Input:
text

Hello, this is a secret message.

Output:
text

ENC:v1:BASE64_ENCODED_DATA

Base64 is useful because encrypted binary data cannot necessarily be represented as valid UTF-8.

Your text module should support:

    String input.
    UTF-8 encoding.
    Encryption.
    Base64 output.
    Base64 decoding.
    Decryption.
    UTF-8 decoding.

File encryption

Your file module should support:

    Encrypting arbitrary file types.
    Decrypting encrypted files.
    Preserving file contents.
    Optional output filename.
    Large files.
    Streaming encryption/decryption.

For large files, avoid reading the entire file into memory.

Use chunked processing with authenticated encryption. One important detail: do not expose decrypted output as a completed file until authentication has been verified. Use a temporary file and rename it after successful verification.
4. Recommended architecture

I would use a layered architecture.
text

                  USER INTERFACE
                        |
              +---------+---------+
              |                   |
            CLI                 Python API
              |                   |
              +---------+---------+
                        |
                  CORE ENGINE
                        |
          +-------------+-------------+
          |             |             |
       Symmetric     Asymmetric    Password
       Encryption    Encryption    Encryption
          |             |             |
          +-------------+-------------+
                        |
                  KEY MANAGEMENT
                        |
          +-------------+-------------+
          |             |             |
       Key Gen       Key Storage   Key Import/
                                    Export
                        |
                   DATA HANDLING
                        |
              +---------+---------+
              |                   |
           Text I/O             File I/O
              |                   |
              +---------+---------+
                        |
                 CRYPTOGRAPHIC
                   PROVIDERS
                        |
              Python Cryptography
                 Argon2id

The idea is that the core engine doesn't need to know whether the input is a text message or a file. It receives data through an appropriate input handler and delegates encryption to the selected encryption provider.
5. Suggested project structure

Here is how I would organize the Python package:
text

pycrypt_toolkit/
│
├── pyproject.toml
├── README.md
├── LICENSE
│
├── src/
│   └── pycrypt_toolkit/
│       │
│       ├── __init__.py
│       ├── config.py
│       ├── exceptions.py
│       │
│       ├── core/
│       │   ├── engine.py
│       │   ├── factory.py
│       │   └── interfaces.py
│       │
│       ├── algorithms/
│       │   ├── symmetric/
│       │   │   ├── aes_gcm.py
│       │   │   └── chacha20.py
│       │   │
│       │   ├── asymmetric/
│       │   │   ├── rsa.py
│       │   │   └── x25519.py
│       │   │
│       │   └── password/
│       │       ├── argon2.py
│       │       └── password_cipher.py
│       │
│       ├── key_management/
│       │   ├── manager.py
│       │   ├── generator.py
│       │   ├── storage.py
│       │   ├── importer.py
│       │   └── exporter.py
│       │
│       ├── handlers/
│       │   ├── text_handler.py
│       │   ├── file_handler.py
│       │   └── stream_handler.py
│       │
│       ├── formats/
│       │   ├── container.py
│       │   └── serialization.py
│       │
│       ├── cli/
│       │   ├── main.py
│       │   └── commands.py
│       │
│       └── utils/
│           ├── encoding.py
│           └── validation.py
│
└── tests/
    ├── test_symmetric.py
    ├── test_asymmetric.py
    ├── test_password.py
    ├── test_key_management.py
    ├── test_text.py
    └── test_files.py

6. Encryption workflow architecture

One of the most important things is making all encryption methods follow a consistent workflow.

I recommend using a strategy pattern so you can add encryption algorithms without changing the core engine.

For example:
python

class EncryptionProvider:

    def encrypt(self, data, key):
        raise NotImplementedError

    def decrypt(self, data, key):
        raise NotImplementedError

Then implement individual providers:
python

class AESGCMProvider(EncryptionProvider):
    pass


class RSAProvider(EncryptionProvider):
    pass


class PasswordProvider(EncryptionProvider):
    pass

Your core engine selects the appropriate provider.
python

class EncryptionEngine:

    def __init__(self, provider):
        self.provider = provider

    def encrypt(self, data, key):
        return self.provider.encrypt(data, key)

    def decrypt(self, data, key):
        return self.provider.decrypt(data, key)

This is a simplified illustration; the actual implementations should also handle nonces, authentication, metadata and key derivation.
7. Encrypted data format

You need a standardized format for storing encrypted data.

Otherwise, your toolkit won't know how to decrypt something without the user specifying all the original encryption parameters.

I recommend creating your own versioned container format.

For example:
json

{
    "format": "PYCRYPT",
    "version": 1,
    "type": "file",
    "algorithm": "AES-256-GCM",
    "key_derivation": {
        "algorithm": "Argon2id",
        "salt": "..."
    },
    "nonce": "...",
    "metadata": {
        "filename": "document.pdf"
    },
    "ciphertext": "..."
}

This is a conceptual example, not necessarily the actual serialization format.

For files, I'd eventually use a binary container rather than JSON because Base64 encoding increases storage requirements.

Your container should identify:

    Encryption algorithm.
    Format version.
    Key derivation algorithm.
    Salt and nonce.
    Wrapped encryption key, if applicable.
    Authentication information.
    Original filename, if needed.

Authenticate the relevant header metadata as associated authenticated data (AAD), so an attacker cannot silently modify algorithm identifiers or other security-relevant fields.
8. Dependencies

I wouldn't implement cryptographic algorithms from scratch.

Use established Python libraries.
Library	Purpose
cryptography	AES-GCM, RSA, X25519, key serialization
argon2-cffi	Password-based key derivation
PyNaCl	Additional cryptographic primitives
Typer	Command-line interface
Rich	CLI output
pytest	Testing

My recommendation: start with cryptography and argon2-cffi. You don't need all these dependencies immediately.
9. CLI interface

A command-line interface would make the project much more practical.

I'd design something like this:
Symmetric encryption
bash

pycrypt encrypt text \
    --method aes-gcm \
    --input "Hello World"

bash

pycrypt encrypt file \
    --method aes-gcm \
    --input document.pdf \
    --output document.enc

Password-based encryption
bash

pycrypt encrypt file \
    --method password \
    --input document.pdf \
    --output document.enc

The CLI should prompt securely for the password rather than accepting it as a command-line argument.
Asymmetric encryption
bash

pycrypt keygen \
    --type rsa \
    --output ./keys/

bash

pycrypt encrypt file \
    --method asymmetric \
    --public-key ./keys/public.pem \
    --input document.pdf

bash

pycrypt decrypt file \
    --private-key ./keys/private.pem \
    --input document.enc

Key management
bash

pycrypt key list

pycrypt key generate --type aes

pycrypt key export --id KEY_ID

pycrypt key import --file key.pem

10. Security considerations

These are particularly important if you intend to publish this as an open-source encryption toolkit.

    Never reuse an AES-GCM nonce with the same key.
    Always authenticate encrypted data.
    Never silently ignore authentication failures.
    Use cryptographically secure random number generation (secrets or the library's random generation facilities).
    Never store passwords directly.
    Protect private keys at rest.
    Avoid logging keys, passwords or plaintext.
    Validate encrypted container headers before processing.
    Prevent path traversal when restoring filenames from encrypted files.
    Use temporary files when decrypting files, publishing the output only after successful authentication.
    Include test vectors and interoperability tests.
    Clearly document that deleting a key does not guarantee secure erasure of previous copies.

Also, don't confuse encryption with digital signatures. I'd consider adding Ed25519 signing and verification as a separate feature.
11. Recommended development roadmap

I wouldn't implement everything simultaneously. Build it incrementally.
Phase	Features	Priority
1	AES-256-GCM text encryption/decryption	Essential
2	AES-256-GCM file encryption/decryption	Essential
3	Password encryption using Argon2id	Essential
4	Key generation and management	Essential
5	RSA-OAEP hybrid encryption	Essential
6	Encrypted key storage	High
7	CLI interface	High
8	Versioned encrypted container format	High
9	Large-file streaming	High
10	X25519 hybrid encryption	Optional
11	Digital signatures	Optional
12	GUI/API integration	Optional
12. My recommended initial technology stack

If I were starting this project, I'd choose:
Component	Technology
Language	Python 3.12+
Main crypto library	cryptography
Symmetric encryption	AES-256-GCM
Asymmetric encryption	RSA-OAEP
Key exchange	X25519
Password derivation	Argon2id
Digital signatures	Ed25519
Serialization	JSON initially, binary container eventually
CLI	Typer
Testing	pytest
Packaging	pyproject.toml
13. One important architectural decision

I would distinguish between three encryption modes:
Mode	Key source	Encryption
Symmetric	Existing/generated secret key	AES-256-GCM
Password	User-provided password	Argon2id → AES-256-GCM
Asymmetric	Public/private key pair	Hybrid encryption

All three should ultimately produce the same general encrypted container format.

This gives you a clean API:
python

# Symmetric
toolkit.encrypt(data, method="symmetric", key=key)

# Password-based
toolkit.encrypt(data, method="password", password=password)

# Asymmetric
toolkit.encrypt(data, method="asymmetric", public_key=public_key)

The input can be text or a file, with the appropriate handler managing the data.
Final recommendation

I'd focus on making this a Python encryption toolkit/library first, CLI application second.

The most important components to get right are:

    EncryptionEngine – coordinates encryption and decryption.
    AlgorithmProviders – implements individual encryption methods.
    KeyManager – handles key generation, storage and lifecycle.
    DataHandlers – handles text, files and streams.
    ContainerFormat – defines how encrypted data is stored and identified.

That separation will make it much easier to introduce new algorithms, additional key-management backends and interfaces in the future.

One design principle I'd stick to: The encryption algorithm should never care whether the original input was a text message, PDF, image, ZIP archive or any other file. It should receive bytes and produce authenticated ciphertext.
