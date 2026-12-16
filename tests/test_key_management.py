import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519

from qcryptx.key_management.manager import KeyManager


@pytest.fixture
def manager(tmp_path):
    return KeyManager(str(tmp_path / "vault"))


def test_generate_rsa(manager):

    key_id = manager.generate_rsa(
        password="test-password"
    )

    assert key_id is not None

    public_key = manager.get_public_key(key_id)

    private_key = manager.get_private_key(
        key_id,
        "test-password",
    )

    assert public_key is not None
    assert private_key is not None
    assert isinstance(public_key, rsa.RSAPublicKey)
    assert isinstance(private_key, rsa.RSAPrivateKey)


def test_wrong_password(manager):

    key_id = manager.generate_rsa(
        password="correct-password"
    )

    with pytest.raises(ValueError):
        manager.get_private_key(
            key_id,
            "wrong-password",
        )


def test_generate_x25519(manager):

    key_id = manager.generate_x25519(
        password="test-password"
    )

    public_key = manager.get_public_key(key_id)
    private_key = manager.get_private_key(key_id, "test-password")

    assert isinstance(public_key, x25519.X25519PublicKey)
    assert isinstance(private_key, x25519.X25519PrivateKey)


def test_generate_ed25519(manager):

    key_id = manager.generate_ed25519(
        password="test-password"
    )

    public_key = manager.get_public_key(key_id)
    private_key = manager.get_private_key(key_id, "test-password")

    assert isinstance(public_key, ed25519.Ed25519PublicKey)
    assert isinstance(private_key, ed25519.Ed25519PrivateKey)


def test_list_keys(manager):

    manager.generate_rsa("test-password")
    manager.generate_ed25519("test-password")

    keys = manager.list_keys()

    assert len(keys) == 2
    assert {key.algorithm for key in keys} == {"RSA-3072", "Ed25519"}


def test_generated_aes_key_and_metadata(manager):
    key, metadata = manager.generate_aes(description="unit-test key")

    assert isinstance(key, bytes)
    assert len(key) == 32
    assert metadata.algorithm == "AES-256"
    assert metadata.key_type == "symmetric"
    assert metadata.description == "unit-test key"
    assert metadata.created_at


def test_keys_and_metadata_persist_across_manager_instances(manager):
    key_id = manager.generate_ed25519("test-password", description="persisted")
    reopened = KeyManager(str(manager.storage.root))

    assert isinstance(reopened.get_public_key(key_id), ed25519.Ed25519PublicKey)
    assert isinstance(reopened.get_private_key(key_id, "test-password"), ed25519.Ed25519PrivateKey)
    metadata = reopened.list_keys()
    assert len(metadata) == 1
    assert metadata[0].key_id == key_id
    assert metadata[0].description == "persisted"


def test_export_public_and_encrypted_private_key(manager, tmp_path):
    key_id = manager.generate_ed25519("test-password")
    public_path = tmp_path / "public.pem"
    private_path = tmp_path / "private.pem"

    manager.export_public_key(key_id, str(public_path))
    manager.export_private_key(key_id, "test-password", str(private_path))

    public_key = serialization.load_pem_public_key(public_path.read_bytes())
    private_key = serialization.load_pem_private_key(
        private_path.read_bytes(),
        password=b"test-password",
    )
    assert isinstance(public_key, ed25519.Ed25519PublicKey)
    assert isinstance(private_key, ed25519.Ed25519PrivateKey)


def test_export_private_key_requires_nonexistent_output_path(manager, tmp_path):
    key_id = manager.generate_ed25519("test-password")
    output_path = tmp_path / "private.pem"
    output_path.write_bytes(b"leave existing file untouched")

    with pytest.raises(FileExistsError):
        manager.export_private_key(key_id, "test-password", str(output_path))

    assert output_path.read_bytes() == b"leave existing file untouched"


def test_delete_key(manager):

    key_id = manager.generate_rsa("test-password")

    manager.delete_key(key_id)

    with pytest.raises(FileNotFoundError):
        manager.get_public_key(key_id)
