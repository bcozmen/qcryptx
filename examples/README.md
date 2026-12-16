# qcryptx examples

Install the project first so Python can import the `qcryptx` package:

```sh
python -m pip install -e .
```

Run the text examples from the repository root:

- `python examples/password_text.py` — password-based encryption.
- `python examples/symmetric_text.py` — AES-256-GCM encryption with a generated key.
- `python examples/asymmetric_text.py` — RSA encryption with a generated key pair.
- `python examples/large_file.py path/to/large_video.mp4` — password-based streaming encryption and decryption. You can override the output paths with `--encrypted` and `--decrypted`.

The text scripts print the decrypted plaintext. The large-file example prompts for a password and writes the encrypted and restored files next to the input by default. Keep generated keys and passwords secure; the text password example uses a hard-coded password only for demonstration.
