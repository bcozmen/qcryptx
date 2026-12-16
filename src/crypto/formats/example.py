Password encryption
python

from formats.container import PyCRContainer

message = b"Hello from PyCrypt!"

encrypted = PyCRContainer.encrypt_password(
    message,
    password="my-password",
)

with open("message.pycr", "wb") as file:
    file.write(encrypted)

Decrypt:
python

with open("message.pycr", "rb") as file:
    encrypted = file.read()

decrypted = PyCRContainer.decrypt(
    encrypted,
    password="my-password",
)

print(decrypted.decode())

Symmetric encryption
python

key = AESGCMProvider.generate_key()

encrypted = PyCRContainer.encrypt_symmetric(
    b"Confidential information",
    key,
)

decrypted = PyCRContainer.decrypt(
    encrypted,
    key=key,
)

Asymmetric encryption
python

private_key, public_key = RSAProvider.generate_keypair()

encrypted = PyCRContainer.encrypt_asymmetric(
    b"Confidential information",
    public_key,
)

decrypted = PyCRContainer.decrypt(
    encrypted,
    private_key=private_key,
)
