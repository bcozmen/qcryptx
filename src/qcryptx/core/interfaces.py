from enum import Enum

class EncryptionMode(str, Enum):
    SYMMETRIC = "symmetric"
    PASSWORD = "password"
    ASYMMETRIC = "asymmetric"
