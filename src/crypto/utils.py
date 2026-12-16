from nacl.utils import random
from nacl.secret import Aead
from nacl.pwhash import argon2id
from nacl.public import PrivateKey, SealedBox

import secrets
import string

KEY_SIZE = Aead.KEY_SIZE
SALT_BYTES = argon2id.SALTBYTES

def generate_password(length):
    """Generates a random password of the specified length.
    The password will contain a mix of uppercase letters, lowercase letters, digits, and special characters.
    """
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def symm_key_generate(length : int) -> bytes:
    """Generates a random symmetric key of the specified length in bytes.
    Args:
        length (int): The length of the key in bytes. Must be one of the valid lengths for the Aead class (16, 24, or 32 bytes).
    Returns:
        bytes: A random symmetric key of the specified length.
    Raises:
        ValueError: If the specified length is not valid for the Aead class.
    """
    return random(length)

def symm_key_encrypt(plainbytes: bytes, key: bytes) -> bytes:
    """
    Encrypts the given plaintext using the provided symmetric key.

    Args:
        plainbytes (bytes): The plaintext to encrypt.
        key (bytes): The symmetric key.

    Returns:
        bytes: The encrypted ciphertext.
    """
    cipher = Aead(key)

    return cipher.encrypt(plainbytes)

def symm_key_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypts the given ciphertext using the provided symmetric key.

    Args:
        ciphertext (bytes): The ciphertext to decrypt.
        key (bytes): The symmetric key.

    Returns:
        bytes: The decrypted plaintext.
    """
    cipher = Aead(key)
    return cipher.decrypt(ciphertext)


def encrypt_with_password(plainbytes: bytes, password: bytes) -> bytes:
    """Encrypts the given plaintext using a key derived from the provided password.

    Args:
        plainbytes (bytes): The plaintext to encrypt.
        password (bytes): The password to derive the encryption key from.

    Returns:
        bytes: The encrypted ciphertext.
    """
    salt = random(SALT_BYTES)
    key = argon2id.kdf(KEY_SIZE, password, salt, opslimit=argon2id.OPSLIMIT_SENSITIVE, memlimit=argon2id.MEMLIMIT_SENSITIVE)
    cipher = Aead(key)
    return salt + cipher.encrypt(plainbytes)

def decrypt_with_password(ciphertext: bytes, password: bytes) -> bytes:
    """Decrypts the given ciphertext using a key derived from the provided password.

    Args:
        ciphertext (bytes): The ciphertext to decrypt.
        password (bytes): The password to derive the decryption key from.

    Returns:
        bytes: The decrypted plaintext.
    """
    salt = ciphertext[:SALT_BYTES]
    key = argon2id.kdf(KEY_SIZE, password, salt, opslimit=argon2id.OPSLIMIT_SENSITIVE, memlimit=argon2id.MEMLIMIT_SENSITIVE)
    cipher = Aead(key)
    return cipher.decrypt(ciphertext[SALT_BYTES:])

def generate_private_key() -> PrivateKey:
    """Generates a new private key for asymmetric encryption.

    Returns:
        PrivateKey: A new private key.
    """
    return PrivateKey.generate()

def encrypt_with_public_key(plainbytes: bytes, public_key: bytes) -> bytes:
    """Encrypts the given plaintext using the provided public key.

    Args:
        plainbytes (bytes): The plaintext to encrypt.
        public_key (bytes): The public key to use for encryption.

    Returns:
        bytes: The encrypted ciphertext.
    """
    sealed_box = SealedBox(public_key)
    return sealed_box.encrypt(plainbytes)

def decrypt_with_private_key(ciphertext: bytes, private_key: bytes) -> bytes:
    """Decrypts the given ciphertext using the provided private key.

    Args:
        ciphertext (bytes): The ciphertext to decrypt.
        private_key (bytes): The private key to use for decryption.

    Returns:
        bytes: The decrypted plaintext.
    """
    sealed_box = SealedBox(private_key)
    return sealed_box.decrypt(ciphertext)


def encrypt_file(input_file_path: str, key: bytes) -> None:
    """Encrypts a file using the provided symmetric key.

    Args:
        input_file_path (str): The path to the input file to encrypt.
        key (bytes): The symmetric key to use for encryption.
    """
    with open(input_file_path, 'rb') as f:
        plaintext = f.read()

    ciphertext = symm_key_encrypt(plaintext, key)

    with open(input_file_path + '.enc', 'wb') as f:
        f.write(ciphertext)

def decrypt_file(input_file_path: str, key: bytes) -> None:
    """Decrypts a file using the provided symmetric key.

    Args:
        input_file_path (str): The path to the input file to decrypt.
        key (bytes): The symmetric key to use for decryption.
    """
    if not input_file_path.endswith('.enc'):
        raise ValueError("Input file must have a .enc extension for decryption.")
    with open(input_file_path, 'rb') as f:
        ciphertext = f.read()

    plaintext = symm_key_decrypt(ciphertext, key)

    with open(input_file_path[:-4], 'wb') as f:
        f.write(plaintext)

def encrypt_file_with_password(input_file_path: str, password: bytes) -> None:
    """Encrypts a file using a key derived from the provided password.

    Args:
        input_file_path (str): The path to the input file to encrypt.
        password (bytes): The password to derive the encryption key from.
    """
    with open(input_file_path, 'rb') as f:
        plaintext = f.read()

    ciphertext = encrypt_with_password(plaintext, password)

    with open(input_file_path + '.enc', 'wb') as f:
        f.write(ciphertext)

    return None

def decrypt_file_with_password(input_file_path: str, password: bytes) -> None:
    """Decrypts a file using a key derived from the provided password.

    Args:
        input_file_path (str): The path to the input file to decrypt.
        password (bytes): The password to derive the decryption key from.
    """
    if not input_file_path.endswith('.enc'):
        raise ValueError("Input file must have a .enc extension for decryption.")
    with open(input_file_path, 'rb') as f:
        ciphertext = f.read()

    plaintext = decrypt_with_password(ciphertext, password)

    with open(input_file_path[:-4], 'wb') as f:
        f.write(plaintext)

    return None