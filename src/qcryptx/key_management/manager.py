from qcryptx.key_management.generator import KeyGenerator
from qcryptx.key_management.serializer import KeySerializer
from qcryptx.key_management.storage import KeyStorage
from qcryptx.key_management.metadata import KeyMetadata


class KeyManager:
    def __init__(self, vault_path="key_vault"):
        self.generator = KeyGenerator()
        self.serializer = KeySerializer()
        self.storage = KeyStorage(vault_path)

    def generate_aes(self, description=""):
        key = self.generator.generate_aes_key()
        metadata = KeyMetadata.create(algorithm="AES-256", key_type="symmetric", description=description)

        return key, metadata

    def generate_rsa(self, password: str, description=""):
        private_key, public_key = (self.generator.generate_rsa_keypair())

        private_data = self.serializer.export_private_key(private_key, password)
        public_data = self.serializer.export_public_key(public_key)

        metadata = KeyMetadata.create(algorithm="RSA-3072", key_type="asymmetric", description=description)

        self.storage.save_key(metadata.key_id + "_private", private_data)
        self.storage.save_key(metadata.key_id + "_public", public_data)

        self.storage.save_metadata(metadata)

        return metadata.key_id

    def generate_x25519(self, password: str, description=""):
        private_key, public_key = (self.generator.generate_x25519_keypair())

        private_data = self.serializer.export_private_key(private_key, password)
        public_data = self.serializer.export_public_key(public_key)

        metadata = KeyMetadata.create(algorithm="X25519", key_type="asymmetric", description=description)

        self.storage.save_key(metadata.key_id + "_private", private_data)
        self.storage.save_key(metadata.key_id + "_public", public_data)

        self.storage.save_metadata(metadata)

        return metadata.key_id

    def generate_ed25519(self, password: str, description=""):
        private_key, public_key = (self.generator.generate_ed25519_keypair())

        private_data = self.serializer.export_private_key(private_key, password)
        public_data = self.serializer.export_public_key(public_key)

        metadata = KeyMetadata.create(algorithm="Ed25519", key_type="asymmetric", description=description)

        self.storage.save_key(metadata.key_id + "_private", private_data)
        self.storage.save_key(metadata.key_id + "_public", public_data)

        self.storage.save_metadata(metadata)
        return metadata.key_id

    def get_public_key(self, key_id: str):
        data = self.storage.load_key(key_id + "_public")

        return self.serializer.import_public_key(data)

    def get_private_key(self, key_id: str, password: str):
        data = self.storage.load_key(key_id + "_private")

        return self.serializer.import_private_key(data, password)

    def list_keys(self):
        return self.storage.list_metadata()

    def delete_key(self, key_id: str):
        self.storage.delete_key(key_id + "_private")
        self.storage.delete_key(key_id + "_public")
        self.storage.delete_key(key_id)

    def export_public_key(self, key_id: str, output_path: str):
        key = self.get_public_key(key_id)
        data = self.serializer.export_public_key(key)

        with open(output_path, "wb") as file:
            file.write(data)

    
    def export_private_key(self, key_id: str, password: str, output_path: str):
        key = self.get_private_key(key_id, password)

        data = self.serializer.export_private_key(
            key,
            password,
        )

        with open(output_path, "xb") as file:
            file.write(data)


if __name__ == "__main__":
    manager = KeyManager()

    key_id = manager.generate_rsa(
        password="my-vault-password",
        description="Main RSA encryption key",
    )

    public_key = manager.get_public_key(key_id)

    private_key = manager.get_private_key(
        key_id,
        "my-vault-password",
    )

