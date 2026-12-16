
import argparse
from qcryptx.utils.password import password_api






parser = argparse.ArgumentParser(description="Encrypt or decrypt files using a password.")
parser.add_argument("path", nargs="?", help="Path to the input file.")
parser.add_argument("--method", choices=["password"], default="password", help="Encryption method to use. Default is 'password'.")


args = parser.parse_args()
print(args)


if args.method == "password":
    password_api(args)

