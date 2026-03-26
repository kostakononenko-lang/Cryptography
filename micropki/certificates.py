from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend


def create_root_certificate(
        subject_name: x509.Name,
        private_key,
        serial_number: int,
        validity_days: int,
        key_type: str
) -> x509.Certificate:
    now = datetime.now(timezone.utc)

    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject_name)
    builder = builder.issuer_name(subject_name)
    builder = builder.serial_number(serial_number)
    builder = builder.not_valid_before(now)
    builder = builder.not_valid_after(now + timedelta(days=validity_days))
    builder = builder.public_key(private_key.public_key())
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True)
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False),
        critical=True)

    ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
    builder = builder.add_extension(ski, critical=False)

    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key())
    builder = builder.add_extension(aki, critical=False)

    if key_type == 'rsa':
        signature_hash = hashes.SHA256()
    else:
        signature_hash = hashes.SHA384()

    return builder.sign(
        private_key=private_key,
        algorithm=signature_hash,
        backend=default_backend())


def save_certificate_pem(certificate: x509.Certificate, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'wb') as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))


def load_certificate_pem(path: Path) -> x509.Certificate:
    with open(path, 'rb') as f:
        return x509.load_pem_x509_certificate(f.read(), default_backend())

def create_csr(
        subject_name: x509.Name,
        private_key,
        key_type: str,
        ca: bool = False,
        path_length: int = None
) -> x509.CertificateSigningRequest:
    builder = x509.CertificateSigningRequestBuilder()
    builder = builder.subject_name(subject_name)

    if ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=path_length),
            critical=True)

    if key_type == 'rsa':
        signature_hash = hashes.SHA256()
    else:
        signature_hash = hashes.SHA384()

    return builder.sign(
        private_key=private_key,
        algorithm=signature_hash,
        backend=default_backend())


def sign_csr(
        csr: x509.CertificateSigningRequest,
        ca_cert: x509.Certificate,
        ca_private_key,
        serial_number: int,
        validity_days: int,
        key_type: str,
        ca_flag: bool = False,
        path_length: int = None,
        key_usage: dict = None,
        extended_key_usage: list = None,
        san_list: list = None
) -> x509.Certificate:
    now = datetime.now(timezone.utc)

    builder = x509.CertificateBuilder()
    builder = builder.subject_name(csr.subject)
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.serial_number(serial_number)
    builder = builder.not_valid_before(now)
    builder = builder.not_valid_after(now + timedelta(days=validity_days))
    builder = builder.public_key(csr.public_key())
    builder = builder.add_extension(
        x509.BasicConstraints(ca=ca_flag, path_length=path_length),
        critical=True)

    if key_usage:
        ku = x509.KeyUsage(
            digital_signature=key_usage.get('digital_signature', False),
            content_commitment=key_usage.get('content_commitment', False),
            key_encipherment=key_usage.get('key_encipherment', False),
            data_encipherment=key_usage.get('data_encipherment', False),
            key_agreement=key_usage.get('key_agreement', False),
            key_cert_sign=key_usage.get('key_cert_sign', False),
            crl_sign=key_usage.get('crl_sign', False),
            encipher_only=False,
            decipher_only=False)
        builder = builder.add_extension(ku, critical=True)

    if extended_key_usage:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(extended_key_usage),
            critical=False)

    if san_list:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False)

    ski = x509.SubjectKeyIdentifier.from_public_key(csr.public_key())
    builder = builder.add_extension(ski, critical=False)

    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key())
    builder = builder.add_extension(aki, critical=False)

    if key_type == 'rsa':
        signature_hash = hashes.SHA256()
    else:
        signature_hash = hashes.SHA384()

    return builder.sign(
        private_key=ca_private_key,
        algorithm=signature_hash,
        backend=default_backend())


def save_private_key_pem(private_key, path: Path, encrypt: bool = False, passphrase: bytes = None):
    path.parent.mkdir(parents=True, exist_ok=True)

    if encrypt and passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase)
        format_type = serialization.PrivateFormat.PKCS8
    else:
        encryption = serialization.NoEncryption()
        format_type = serialization.PrivateFormat.PKCS8

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=format_type,
        encryption_algorithm=encryption
    )

    with open(path, 'wb') as f:
        f.write(pem)

    # Set permissions
    import os
    if os.name == 'posix':
        os.chmod(path, 0o600)