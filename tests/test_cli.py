import base64

import pytest
from cryptography.hazmat.primitives import serialization

from qcryptx.cli import main


def test_cli_password_text_round_trip(monkeypatch, capsys):
    monkeypatch.setattr("qcryptx.cli.getpass.getpass", lambda prompt: "test-password")

    assert main(["encrypt-text", "Hello from qcryptx!"]) == 0
    encrypted = capsys.readouterr().out.strip()
    assert base64.b64decode(encrypted)

    assert main(["decrypt-text", encrypted]) == 0
    assert capsys.readouterr().out == "Hello from qcryptx!"


def test_cli_keygen_and_symmetric_file_round_trip(tmp_path, capsys):
    key_path = tmp_path / "aes.key"
    source = tmp_path / "payload.bin"
    encrypted = tmp_path / "payload.bin.pycr"
    decrypted = tmp_path / "decrypted.bin"
    source.write_bytes(b"CLI symmetric test")

    main(["keygen-aes", str(key_path)])
    assert len(bytes.fromhex(key_path.read_text().strip())) == 32
    capsys.readouterr()

    main(["encrypt-file", str(source), "--method", "symmetric", "--key-file", str(key_path)])
    assert encrypted.exists()
    capsys.readouterr()

    main([
        "decrypt-file", str(encrypted), "--output", str(decrypted),
        "--method", "symmetric", "--key-file", str(key_path),
    ])
    assert decrypted.read_bytes() == source.read_bytes()


def test_cli_streaming_uses_pycs_extension_and_autodetects_format(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("qcryptx.cli.getpass.getpass", lambda prompt: "test-password")
    source = tmp_path / "video.bin"
    encrypted = tmp_path / "video.bin.pycs"
    restored = tmp_path / "restored.bin"
    source.write_bytes(b"streaming command line test")

    main(["encrypt-file", str(source), "--streaming"])
    capsys.readouterr()
    assert encrypted.exists()

    main(["decrypt-file", str(encrypted), "--output", str(restored)])
    capsys.readouterr()
    assert restored.read_bytes() == b"streaming command line test"


def test_cli_rsa_key_generation_writes_encrypted_private_key(tmp_path, monkeypatch, capsys):
    passwords = iter(["strong-password", "strong-password"])
    monkeypatch.setattr("qcryptx.cli.getpass.getpass", lambda prompt: next(passwords))
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"

    main(["keygen-rsa", str(private_path), str(public_path)])

    private_key = serialization.load_pem_private_key(
        private_path.read_bytes(), password=b"strong-password"
    )
    public_key = serialization.load_pem_public_key(public_path.read_bytes())
    assert private_key.key_size == public_key.key_size == 3072
    assert private_path.stat().st_mode & 0o777 == 0o600
    assert public_path.stat().st_mode & 0o777 == 0o644
    capsys.readouterr()


def test_cli_refuses_to_overwrite_aes_key_file(tmp_path):
    key_path = tmp_path / "existing.key"
    key_path.write_text("keep this key")

    with pytest.raises(SystemExit) as exc_info:
        main(["keygen-aes", str(key_path)])

    assert exc_info.value.code == 2
    assert key_path.read_text() == "keep this key"
