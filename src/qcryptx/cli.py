"""Command-line interface for qcryptx."""

import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization

from qcryptx import PyCrypt
from qcryptx.algorithms.asymmetric.rsa import RSAProvider
from qcryptx.algorithms.symmetric.aes_gcm import AESGCMProvider
from qcryptx.core.exceptions import UnsupportedOperationError


METHODS = ("password", "symmetric", "asymmetric")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qcryptx",
        description="Encrypt and decrypt text and files with qcryptx.",
    )
    parser.add_argument("--version", action="version", version="qcryptx 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)

    encrypt_text = commands.add_parser("encrypt-text", help="Encrypt UTF-8 text")
    encrypt_text.add_argument("text", nargs="?", help="Text to encrypt; reads stdin when omitted")
    encrypt_text.add_argument("--method", choices=METHODS, default="password")
    encrypt_text.add_argument("--key-file", type=Path, help="AES key file containing hexadecimal key bytes")
    encrypt_text.add_argument("--public-key-file", type=Path, help="RSA public key in PEM format")

    decrypt_text = commands.add_parser("decrypt-text", help="Decrypt Base64-encoded text")
    decrypt_text.add_argument("encrypted", nargs="?", help="Base64 ciphertext; reads stdin when omitted")
    decrypt_text.add_argument("--method", choices=METHODS, default="password")
    decrypt_text.add_argument("--key-file", type=Path, help="AES key file containing hexadecimal key bytes")
    decrypt_text.add_argument("--private-key-file", type=Path, help="Encrypted RSA private key in PEM format")

    encrypt_file = commands.add_parser("encrypt-file", help="Encrypt a file")
    encrypt_file.add_argument("input", type=Path)
    encrypt_file.add_argument("--output", type=Path)
    encrypt_file.add_argument("--method", choices=METHODS, default="password")
    encrypt_file.add_argument("--key-file", type=Path, help="AES key file containing hexadecimal key bytes")
    encrypt_file.add_argument("--public-key-file", type=Path, help="RSA public key in PEM format")
    encrypt_file.add_argument("--streaming", action="store_true", help="Use the PYCS streaming format")
    encrypt_file.add_argument("--chunk-size", type=int, default=1024 * 1024)

    decrypt_file = commands.add_parser("decrypt-file", help="Decrypt a PYCR or PYCS file")
    decrypt_file.add_argument("input", type=Path)
    decrypt_file.add_argument("--output", type=Path)
    decrypt_file.add_argument("--method", choices=METHODS, default="password")
    decrypt_file.add_argument("--key-file", type=Path, help="AES key file containing hexadecimal key bytes")
    decrypt_file.add_argument("--private-key-file", type=Path, help="Encrypted RSA private key in PEM format")

    keygen_aes = commands.add_parser("keygen-aes", help="Generate an AES-256 key file")
    keygen_aes.add_argument("output", type=Path)

    keygen_rsa = commands.add_parser("keygen-rsa", help="Generate an encrypted RSA key pair")
    keygen_rsa.add_argument("private_key_output", type=Path)
    keygen_rsa.add_argument("public_key_output", type=Path)

    return parser


def _read_text(value: str | None) -> str:
    if value is not None:
        return value
    if sys.stdin.isatty():
        return input("Text: ")
    return sys.stdin.read()


def _read_base64(value: str | None) -> bytes:
    encoded = _read_text(value).strip()
    try:
        return base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Ciphertext must be valid Base64.") from exc


def _read_aes_key(path: Path | None) -> bytes:
    if path is None:
        raise ValueError("--key-file is required for symmetric encryption.")
    try:
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f"Could not read AES key from {path}.") from exc
    if len(key) != AESGCMProvider.KEY_SIZE:
        raise ValueError("AES key file must contain a 32-byte key encoded as hex.")
    return key


def _read_public_key(path: Path | None):
    if path is None:
        raise ValueError("--public-key-file is required for asymmetric encryption.")
    try:
        return serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError(f"Could not load RSA public key from {path}.") from exc


def _read_private_key(path: Path | None):
    if path is None:
        raise ValueError("--private-key-file is required for asymmetric decryption.")
    password = getpass.getpass("Private-key password: ").encode("utf-8")
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password=password)
    except (OSError, ValueError, TypeError) as exc:
        raise ValueError("Could not load private key; check the file and password.") from exc


def _credentials(args: argparse.Namespace, *, encrypting: bool) -> dict:
    if args.method == "password":
        return {"password": getpass.getpass("Encryption password: ")}
    if args.method == "symmetric":
        return {"key": _read_aes_key(args.key_file)}
    if encrypting:
        return {"public_key": _read_public_key(args.public_key_file)}
    return {"private_key": _read_private_key(args.private_key_file)}


def _write_new_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    file_descriptor = os.open(path, flags, mode)
    with os.fdopen(file_descriptor, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def _run_keygen_aes(args: argparse.Namespace) -> None:
    key = AESGCMProvider.generate_key()
    _write_new_file(args.output, (key.hex() + "\n").encode("ascii"))
    print(f"AES key written to {args.output}")


def _run_keygen_rsa(args: argparse.Namespace) -> None:
    if args.private_key_output == args.public_key_output:
        raise ValueError("Private and public keys must use different output paths.")
    if args.private_key_output.exists() or args.public_key_output.exists():
        raise FileExistsError("Refusing to overwrite an existing key file.")

    password = getpass.getpass("New private-key password: ")
    confirmation = getpass.getpass("Confirm private-key password: ")
    if not password or password != confirmation:
        raise ValueError("Passwords must be non-empty and match.")

    private_key, public_key = RSAProvider.generate_keypair()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _write_new_file(args.private_key_output, private_bytes)
    try:
        _write_new_file(args.public_key_output, public_bytes, mode=0o644)
    except Exception:
        args.private_key_output.unlink(missing_ok=True)
        raise

    print(f"Private key written to {args.private_key_output}")
    print(f"Public key written to {args.public_key_output}")


def _default_decrypted_path(input_path: Path) -> Path:
    name = input_path.name
    for suffix in (".pycs", ".pycr"):
        if name.endswith(suffix):
            return input_path.with_name(name[:-len(suffix)])
    return input_path.with_name(name + ".decrypted")


def _run(args: argparse.Namespace) -> None:
    crypto = PyCrypt()

    if args.command == "encrypt-text":
        encrypted = crypto.encrypt_text(
            _read_text(args.text),
            method=args.method,
            **_credentials(args, encrypting=True),
        )
        print(base64.b64encode(encrypted).decode("ascii"))
    elif args.command == "decrypt-text":
        plaintext = crypto.decrypt_text(
            _read_base64(args.encrypted),
            **_credentials(args, encrypting=False),
        )
        print(plaintext, end="")
    elif args.command == "encrypt-file":
        output = args.output or Path(str(args.input) + (".pycs" if args.streaming else ".pycr"))
        crypto.encrypt_file(
            args.input,
            output,
            method=args.method,
            streaming=args.streaming,
            chunk_size=args.chunk_size,
            **_credentials(args, encrypting=True),
        )
        print(f"Encrypted file written to {output}")
    elif args.command == "decrypt-file":
        output = args.output or _default_decrypted_path(args.input)
        crypto.decrypt_file(
            args.input,
            output,
            **_credentials(args, encrypting=False),
        )
        print(f"Decrypted file written to {output}")
    elif args.command == "keygen-aes":
        _run_keygen_aes(args)
    elif args.command == "keygen-rsa":
        _run_keygen_rsa(args)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        _run(args)
    except (OSError, TypeError, ValueError, InvalidTag, UnsupportedOperationError, NotImplementedError) as exc:
        parser.exit(2, f"qcryptx: error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
