from cryptography.hazmat.primitives.asymmetric import rsa, x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyGenerator:
    RSA_KEY_SIZE = 3072
    RSA_PUBLIC_EXPONENT = 65537

    @staticmethod
    def generate_aes_key() -> bytes:
        """Generate a 256-bit AES key."""
        return AESGCM.generate_key(bit_length=256)

    @classmethod
    def generate_rsa_keypair(cls) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """Generate an RSA-3072 key pair."""
        private_key = rsa.generate_private_key(public_exponent=cls.RSA_PUBLIC_EXPONENT, key_size=cls.RSA_KEY_SIZE,)

        return private_key, private_key.public_key()

    @staticmethod
    def generate_x25519_keypair() -> tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
        """Generate an X25519 key pair."""
        private_key = x25519.X25519PrivateKey.generate()

        return private_key, private_key.public_key()

    @staticmethod
    def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey,ed25519.Ed25519PublicKey]:
        """Generate an Ed25519 key pair."""
        private_key = ed25519.Ed25519PrivateKey.generate()

        return private_key, private_key.public_key()
