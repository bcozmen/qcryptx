"""Password-based streaming encryption for a large file.

Usage after installing the project in editable mode:
    python examples/large_file.py path/to/large_video.mp4
"""

import argparse
from getpass import getpass
from pathlib import Path

from qcryptx import PyCrypt


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt and decrypt a file using qcryptx streaming.")
    parser.add_argument("input", type=Path, help="Path to the file to encrypt")
    parser.add_argument("--encrypted", type=Path, help="Encrypted output path")
    parser.add_argument("--decrypted", type=Path, help="Decrypted output path")
    args = parser.parse_args()

    encrypted_path = args.encrypted or args.input.with_name(args.input.name + ".pycs")
    decrypted_path = args.decrypted or args.input.with_name(f"{args.input.stem}_decrypted{args.input.suffix}")
    password = getpass("Encryption password: ")

    crypto = PyCrypt()
    crypto.encrypt_file(
        input_path=str(args.input),
        output_path=str(encrypted_path),
        method="password",
        password=password,
        streaming=True,
    )
    print(f"Encrypted file: {encrypted_path}")

    # PyCrypt detects the PYCS format automatically during file decryption.
    crypto.decrypt_file(
        input_path=str(encrypted_path),
        output_path=str(decrypted_path),
        password=password,
    )
    print(f"Decrypted file: {decrypted_path}")


if __name__ == "__main__":
    main()
