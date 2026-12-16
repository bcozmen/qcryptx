import secrets
import os
import getpass
import string

from pathlib import Path
from nacl.utils import random
from nacl.secret import Aead
from nacl.pwhash import argon2id

from qcryptx.utils.utils import clear_terminal

SALT_BYTES = argon2id.SALTBYTES
KEY_SIZE = Aead.KEY_SIZE
OPSLIMIT = argon2id.OPSLIMIT_MODERATE
MEMLIMIT = argon2id.MEMLIMIT_MODERATE



def generate_password(length):
    """Generates a random password of the specified length.
    The password will contain a mix of uppercase letters, lowercase letters, digits, and special characters.
    """
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def encrypt_with_password(plainbytes: bytes, password: bytes, salt_bytes: int, key_size: int) -> bytes:
    """Encrypts the given plaintext using a key derived from the provided password.

    Args:
        plainbytes (bytes): The plaintext to encrypt.
        password (bytes): The password to derive the encryption key from.

    Returns:
        bytes: The encrypted ciphertext.
    """
    salt = random(salt_bytes)
    key = argon2id.kdf(key_size, password, salt, opslimit=OPSLIMIT, memlimit=MEMLIMIT)
    cipher = Aead(key)
    return salt + cipher.encrypt(plainbytes)


def decrypt_with_password(ciphertext: bytes, password: bytes, salt_bytes: int, key_size: int) -> bytes:
    """Decrypts the given ciphertext using a key derived from the provided password.

    Args:
        ciphertext (bytes): The ciphertext to decrypt.
        password (bytes): The password to derive the decryption key from.

    Returns:
        bytes: The decrypted plaintext.
    """
    salt = ciphertext[:salt_bytes]
    key = argon2id.kdf(key_size, password, salt, opslimit=OPSLIMIT, memlimit=MEMLIMIT)
    cipher = Aead(key)
    return cipher.decrypt(ciphertext[salt_bytes:])

def check_overwrite(file_path: Path) -> bool:
    """Checks if a file exists and prompts the user for confirmation to overwrite it.

    Args:
        file_path (Path): The path to the file to check.
    
    Returns:
        bool: True if the file can be overwritten, False otherwise.
    """
    if file_path.exists():
        inp = input(f"Warning: The file {file_path} already exists and will be overwritten. Do you want to continue? (y): ").strip().lower()
        if inp != 'y':
            print("Operation cancelled.")
            return False
    return True

def encrypt_file_with_password(input_file_path: str | Path, password: bytes, salt_bytes: int, key_size: int) -> None:
    """Encrypts the contents of a file using a key derived from the provided password.

    Args:
        input_file_path (str): The path to the input file to encrypt.
        password (bytes): The password to derive the encryption key from.
    """
    input_path = Path(input_file_path)
    with input_path.open('rb') as f:
        plaintext = f.read()
    ciphertext = encrypt_with_password(plaintext, password, salt_bytes, key_size)
    
    output_path = input_path.with_name(input_path.name + '.enc')
    if not check_overwrite(output_path):
        return False
    with output_path.open('wb') as f:
        f.write(ciphertext)
        f.flush()
        os.fsync(f.fileno())
    return True

def decrypt_file_with_password(input_file_path: str | Path, password: bytes, salt_bytes: int, key_size: int) -> None:
    """Decrypts the contents of a file using a key derived from the provided password.

    Args:
        input_file_path (str): The path to the input file to decrypt.
        password (bytes): The password to derive the decryption key from.
    """
    input_path = Path(input_file_path)
    with input_path.open('rb') as f:
        ciphertext = f.read()
    plaintext = decrypt_with_password(ciphertext, password, salt_bytes, key_size)
    output_path = input_path.with_name(input_path.name[:-4])
    if not check_overwrite(output_path):
        return False
    with output_path.open('wb') as f:
        f.write(plaintext)
    return True

def password_api(args, SALT_BYTES=SALT_BYTES, KEY_SIZE=KEY_SIZE):
    if args.path is None:
        action = input("Do you want to encrypt or decrypt a file? (e/d): ").strip().lower()
        action_string = "encrypt" if action == 'e' else "decrypt"
        text = input(f"Enter the text to {action_string}: ")

        password = getpass.getpass("Enter a password: ").encode()

        if action == 'e':
            ciphertext = encrypt_with_password(text.encode(), password, SALT_BYTES, KEY_SIZE)
            print(f"Encrypted text: \n{ciphertext.hex()}\n")
        else:
            plaintext = decrypt_with_password(bytes.fromhex(text), password, SALT_BYTES, KEY_SIZE)
            print(f"Decrypted text: \n{plaintext.decode()}\n")
        input("Press Enter to exit...")
        clear_terminal()
    else:
        path = Path(args.path).expanduser().resolve()
        password = getpass.getpass("Enter a password: ").encode()
        if path.suffix == '.enc':
            ret = decrypt_file_with_password(path, password, SALT_BYTES, KEY_SIZE)
            if not ret:
                return
            print(f"File decrypted: {path.with_name(path.name[:-4])}")
        else:
            ret = encrypt_file_with_password(path, password, SALT_BYTES, KEY_SIZE)
            if not ret:
                print("Encryption failed.")
                return
            print(f"File encrypted: {path.with_name(path.name + '.enc')}")