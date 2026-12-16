#!/home/boz/.local/bin/crypto-venv/bin/python
import os
import base64
import getpass
import secrets
import string

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

def clear_terminal():
    os.system('cls' if os.name == 'nt' else 'clear')

# Configuration
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32

# Format identifier
MAGIC = b"TXT1"

def generate_password(length=32):

    if length < 16:
        raise ValueError("Password length must be at least 16.")

    characters = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    password = ''.join(
        secrets.choice(characters)
        for _ in range(length)
    )

    return password


def derive_key(password, salt):
    """
    Derive a 256-bit encryption key from a password
    using Argon2id.
    """
    kdf = Argon2id(salt=salt, length=KEY_SIZE, iterations=3, lanes=4, memory_cost=65536)
    return kdf.derive(password.encode("utf-8"))


def encrypt_text(text, password):
    """
    Encrypt text using AES-256-GCM.
    """

    # Generate random salt
    salt = os.urandom(SALT_SIZE)

    # Derive encryption key
    key = derive_key(password, salt)

    # Generate random nonce
    nonce = os.urandom(NONCE_SIZE)

    # Initialize AES-256-GCM
    aes = AESGCM(key)

    # Encrypt text
    ciphertext = aes.encrypt(nonce, text.encode("utf-8"), None)

    # Combine all required data
    encrypted_data = MAGIC + salt + nonce + ciphertext

    # Encode as Base64
    return base64.urlsafe_b64encode(encrypted_data).decode("ascii")


def decrypt_text(encrypted_text, password):
    """
    Decrypt AES-256-GCM encrypted text.
    """
    try:
        # Decode Base64
        data = base64.b64decode(encrypted_text, altchars=b"-_", validate=True)

        # Minimum size: header + salt + nonce + GCM tag
        minimum_size = 4 + SALT_SIZE + NONCE_SIZE + 16

        if len(data) < minimum_size:
            raise ValueError("Invalid encrypted data")

        # Verify format
        if data[:4] != MAGIC:
            raise ValueError("Unsupported data format")

        # Extract components
        offset = 4

        salt = data[offset:offset + SALT_SIZE]
        offset += SALT_SIZE

        nonce = data[offset:offset + NONCE_SIZE]
        offset += NONCE_SIZE

        ciphertext = data[offset:]

        # Derive the same encryption key
        key = derive_key(password, salt)

        # Initialize AES-256-GCM
        aes = AESGCM(key)

        # Decrypt and authenticate
        plaintext = aes.decrypt(nonce, ciphertext, None)

        return plaintext.decode("utf-8")

    except Exception:
        raise ValueError(
            "Decryption failed: incorrect password "
            "or corrupted encrypted data."
        ) from None


def main():

    print("\n=== SECURE TEXT ENCRYPTION ===")

    print("1. Encrypt")
    print("2. Decrypt")
    print("3. Generate Password")

    choice = input("\nSelect option: ")

    if choice == "3":

        length = int(input("Password length (default 32): ") or 32)

        password = generate_password(length)

        print("\nGenerated password:")
        print(password)

        input("\nPress Enter to return to the main menu...")
        clear_terminal()
        return


    password = getpass.getpass("Enter password: ")

    if not password:
        print("Password cannot be empty.")
        return

    if choice == "1":

        #text = input("\nEnter text: ")
        text = getpass.getpass("\nEnter text (input hidden): ")
        encrypted = encrypt_text(text, password)

        print("\nEncrypted text:")
        print(encrypted)


    elif choice == "2":

        encrypted = input("\nEnter encrypted text: ")

        try:
            decrypted = decrypt_text(encrypted, password)

            print("\nDecrypted text:")
            print(decrypted)

        except ValueError as error:
            print("\n" + str(error))

        input("\nPress Enter to return to the main menu...")
        clear_terminal()


    else:
        print("Invalid option.")


if __name__ == "__main__":
    main()
