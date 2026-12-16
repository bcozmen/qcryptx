import secrets

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True, slots=True)
class RSAEncryptedData:
    encrypted_key: bytes
    nonce: bytes
    ciphertext: bytes


class RSAProvider:

    KEY_SIZE = 32
    NONCE_SIZE = 12
    TAG_SIZE = 16
    RSA_KEY_SIZE = 3072

    @staticmethod
    def _oaep_padding():
        return padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None,
        )

    @classmethod
    def generate_keypair(cls):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=cls.RSA_KEY_SIZE,
        )

        return private_key, private_key.public_key()

    @classmethod
    def encrypt(cls, data: bytes, public_key: rsa.RSAPublicKey) -> RSAEncryptedData:
        if not isinstance(data, bytes):
            raise TypeError("Data must be bytes.")

        if not isinstance(public_key, rsa.RSAPublicKey):
            raise TypeError("Invalid RSA public key.")

        if public_key.key_size < cls.RSA_KEY_SIZE:
            raise ValueError("RSA key must be at least 3072 bits.")

        aes_key = secrets.token_bytes(cls.KEY_SIZE)
        nonce = secrets.token_bytes(cls.NONCE_SIZE)

        ciphertext = AESGCM(aes_key).encrypt(nonce, data, None)

        encrypted_key = public_key.encrypt(aes_key, cls._oaep_padding())

        return RSAEncryptedData(encrypted_key=encrypted_key, nonce=nonce, ciphertext=ciphertext)

    @classmethod
    def decrypt(cls, encrypted: RSAEncryptedData, private_key: rsa.RSAPrivateKey) -> bytes:
        if not isinstance(encrypted, RSAEncryptedData):
            raise TypeError("Invalid encrypted data.")

        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise TypeError("Invalid RSA private key.")

        if private_key.key_size < cls.RSA_KEY_SIZE:
            raise ValueError("RSA key must be at least 3072 bits.")

        if len(encrypted.encrypted_key) != private_key.key_size // 8:
            raise ValueError("Invalid encrypted key size.")

        if len(encrypted.nonce) != cls.NONCE_SIZE:
            raise ValueError("Invalid nonce size.")

        if len(encrypted.ciphertext) < cls.TAG_SIZE:
            raise ValueError("Invalid ciphertext.")

        aes_key = private_key.decrypt(encrypted.encrypted_key, cls._oaep_padding())

        if len(aes_key) != cls.KEY_SIZE:
            raise ValueError("Invalid AES key.")

        return AESGCM(aes_key).decrypt(encrypted.nonce, encrypted.ciphertext, None)
