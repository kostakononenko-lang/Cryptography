import os
import secrets
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend
from cryptography import x509
from cryptography.x509.oid import NameOID


def generate_rsa_key(key_size: int = 4096) -> rsa.RSAPrivateKey:
    if key_size not in [2048, 4096]:
        raise ValueError(f"RSA key size must be 2048 or 4096, got {key_size}")

    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend())


def generate_ecc_key(curve_size: int = 384) -> ec.EllipticCurvePrivateKey:
    if curve_size == 256:
        curve = ec.SECP256R1()
    elif curve_size == 384:
        curve = ec.SECP384R1()
    else:
        raise ValueError(f"ECC curve must be P-256 (256) or P-384 (384), got size {curve_size}")

    return ec.generate_private_key(
        curve,
        backend=default_backend())


def encrypt_private_key(private_key, passphrase: bytes) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase))


def load_encrypted_private_key(key_path: Path, passphrase: bytes):
    with open(key_path, 'rb') as f:
        key_data = f.read()

    return serialization.load_pem_private_key(
        key_data,
        password=passphrase,
        backend=default_backend())


def parse_dn_string(dn_string: str) -> x509.Name:
    dn_string = dn_string.strip()

    if dn_string.startswith('/'):
        parts = dn_string[1:].split('/')
    else:
        parts = dn_string.split(',')

    name_components = []

    for part in parts:
        if not part.strip():
            continue

        if '=' not in part:
            raise ValueError(f"Invalid DN component: {part}")

        key, value = part.split('=', 1)
        key = key.strip().upper()
        value = value.strip()

        if key == 'CN':
            name_components.append(x509.NameAttribute(NameOID.COMMON_NAME, value))
        elif key == 'O':
            name_components.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, value))
        elif key == 'OU':
            name_components.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, value))
        elif key == 'C':
            if len(value) != 2:
                raise ValueError(f"Country code must be 2 letters: {value}")
            name_components.append(x509.NameAttribute(NameOID.COUNTRY_NAME, value))
        elif key == 'ST':
            name_components.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, value))
        elif key == 'L':
            name_components.append(x509.NameAttribute(NameOID.LOCALITY_NAME, value))
        elif key == 'EMAIL':
            name_components.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, value))
        else:
            raise ValueError(f"Unsupported DN component: {key}")

    if not name_components:
        raise ValueError("No valid DN components found")

    return x509.Name(name_components)

def generate_serial_number() -> int:
    # Generate 19 random bytes (152 bits) to be safe
    random_bytes = secrets.token_bytes(19)
    return int.from_bytes(random_bytes, byteorder='big')

def ensure_directory(path: Path, mode: int = 0o755) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == 'posix':
        os.chmod(path, mode)

def set_file_permissions(path: Path, mode: int) -> None:
    if os.name == 'posix':
        os.chmod(path, mode)