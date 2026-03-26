from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
from cryptography.hazmat.primitives import serialization
from . import crypto_utils
from . import certificates
from . import templates
from . import san_utils
from .database import CertificateDB
from .serial import SerialGenerator
from .logger import get_logger


class RootCA:
    def __init__(self, out_dir: Path, db: Optional[CertificateDB] = None):
        self.out_dir = Path(out_dir)
        self.private_dir = self.out_dir / "private"
        self.certs_dir = self.out_dir / "certs"
        self.db = db
        self.serial_gen = SerialGenerator(db) if db else SerialGenerator()
        self.logger = get_logger()

    def init_ca(
            self,
            subject_dn: str,
            key_type: str,
            key_size: int,
            passphrase: bytes,
            validity_days: int,
            force: bool = False
    ) -> dict:
        self.logger.info("=" * 50)
        self.logger.info("Root CA Initialization")
        self.logger.info("=" * 50)

        crypto_utils.ensure_directory(self.private_dir, mode=0o700)
        crypto_utils.ensure_directory(self.certs_dir, mode=0o755)

        key_path = self.private_dir / "ca.key.pem"
        cert_path = self.certs_dir / "ca.cert.pem"

        if not force and (key_path.exists() or cert_path.exists()):
            raise FileExistsError(
                f"CA files already exist in {self.out_dir}. Use --force to overwrite.")

        self.logger.info(f"Generating {key_type.upper()} key ({key_size} bit)")
        if key_type == 'rsa':
            private_key = crypto_utils.generate_rsa_key(key_size)
        else:
            private_key = crypto_utils.generate_ecc_key(key_size)

        serial_number = crypto_utils.generate_serial_number()
        serial_hex = f"{serial_number:040x}"
        self.logger.info(f"Serial number: {serial_hex}")
        subject = crypto_utils.parse_dn_string(subject_dn)
        self.logger.info(f"Subject: {subject_dn}")
        self.logger.info("Creating self-signed certificate...")
        certificate = certificates.create_root_certificate(
            subject_name=subject,
            private_key=private_key,
            serial_number=serial_number,
            validity_days=validity_days,
            key_type=key_type)
        self.logger.info(f"Saving private key: {key_path}")
        encrypted_key = crypto_utils.encrypt_private_key(private_key, passphrase)
        key_path.write_bytes(encrypted_key)
        crypto_utils.set_file_permissions(key_path, 0o600)
        self.logger.info(f"Saving certificate: {cert_path}")
        certificates.save_certificate_pem(certificate, cert_path)
        policy_path = self.out_dir / "policy.txt"
        self._create_policy(
            policy_path, subject_dn, serial_hex,
            certificate.not_valid_before, certificate.not_valid_after,
            key_type, key_size)
        if self.db:
            self.logger.info("Inserting Root CA into database")
            cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode('utf-8')
            self.db.insert_certificate(
                serial_hex=serial_hex,
                subject=subject_dn,
                issuer=subject_dn,
                not_before=certificate.not_valid_before,
                not_after=certificate.not_valid_after,
                cert_pem=cert_pem,
                status="valid")
        self.logger.info("Root CA initialization completed")

        return {
            "key_path": str(key_path),
            "cert_path": str(cert_path),
            "policy_path": str(policy_path),
            "serial_number": serial_hex,
            "subject": subject_dn,
            "not_before": certificate.not_valid_before.isoformat(),
            "not_after": certificate.not_valid_after.isoformat()
        }

    def _create_policy(self, path, subject_dn, serial_hex, not_before, not_after, key_type, key_size):
        content = f"""MicroPKI Root CA Policy
{'=' * 40}

CA Name: {subject_dn}
Serial Number: {serial_hex}
Valid From: {not_before.isoformat()}
Valid To: {not_after.isoformat()}

Cryptographic Parameters:
  Algorithm: {key_type.upper()}
  Key Size: {key_size} bits

Purpose:
  Root CA for MicroPKI demonstration.
  Used to sign Intermediate CAs and issue certificates.

Created: {datetime.now(timezone.utc).isoformat()}
"""
        path.write_text(content)

    def create_intermediate_ca(
            self,
            root_cert_path: Path,
            root_key_path: Path,
            root_passphrase: bytes,
            subject_dn: str,
            key_type: str,
            key_size: int,
            passphrase: bytes,
            validity_days: int,
            path_length: int = 0,
            force: bool = False
    ) -> dict:
        self.logger.info("=" * 50)
        self.logger.info("Intermediate CA Creation")
        self.logger.info("=" * 50)

        root_cert = certificates.load_certificate_pem(root_cert_path)
        root_key = crypto_utils.load_encrypted_private_key(root_key_path, root_passphrase)

        key_path = self.private_dir / "intermediate.key.pem"
        cert_path = self.certs_dir / "intermediate.cert.pem"

        if not force and (key_path.exists() or cert_path.exists()):
            raise FileExistsError(f"Intermediate CA files already exist. Use --force to overwrite.")

        self.logger.info(f"Generating {key_type.upper()} key for Intermediate CA")
        if key_type == 'rsa':
            private_key = crypto_utils.generate_rsa_key(key_size)
        else:
            private_key = crypto_utils.generate_ecc_key(key_size)

        subject = crypto_utils.parse_dn_string(subject_dn)

        self.logger.info("Creating CSR for Intermediate CA")
        csr = certificates.create_csr(
            subject_name=subject,
            private_key=private_key,
            key_type=key_type,
            ca=True,
            path_length=path_length)

        serial_hex = self.serial_gen.generate_unique()
        serial_number = int(serial_hex, 16)
        self.logger.info(f"Serial number: {serial_hex}")

        self.logger.info("Signing Intermediate CA certificate with Root CA")

        key_usage = {
            'digital_signature': True,
            'key_cert_sign': True,
            'crl_sign': True
        }

        certificate = certificates.sign_csr(
            csr=csr,
            ca_cert=root_cert,
            ca_private_key=root_key,
            serial_number=serial_number,
            validity_days=validity_days,
            key_type=key_type,
            ca_flag=True,
            path_length=path_length,
            key_usage=key_usage)

        self.logger.info(f"Saving Intermediate CA key: {key_path}")
        certificates.save_private_key_pem(private_key, key_path, encrypt=True, passphrase=passphrase)

        self.logger.info(f"Saving Intermediate CA certificate: {cert_path}")
        certificates.save_certificate_pem(certificate, cert_path)

        policy_path = self.out_dir / "policy.txt"
        self._update_policy_intermediate(policy_path, subject_dn, serial_hex,
                                         certificate.not_valid_before, certificate.not_valid_after,
                                         key_type, key_size, path_length, str(root_cert.subject))

        if self.db:
            self.logger.info("Inserting Intermediate CA into database")
            cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode('utf-8')
            self.db.insert_certificate(
                serial_hex=serial_hex,
                subject=subject_dn,
                issuer=str(root_cert.subject),
                not_before=certificate.not_valid_before,
                not_after=certificate.not_valid_after,
                cert_pem=cert_pem,
                status="valid")

        return {
            "key_path": str(key_path),
            "cert_path": str(cert_path),
            "serial_number": serial_hex,
            "subject": subject_dn
        }

    def _update_policy_intermediate(self, path, subject_dn, serial_hex, not_before, not_after,
                                    key_type, key_size, path_length, issuer):
        content = f"""
{'=' * 40}
Intermediate CA
{'=' * 40}
Issuer: {issuer}
Subject: {subject_dn}
Serial: {serial_hex}
Valid From: {not_before.isoformat()}
Valid To: {not_after.isoformat()}
Algorithm: {key_type.upper()} {key_size} bit
Path Length: {path_length}
"""
        with open(path, 'a') as f:
            f.write(content)

    def issue_certificate(
            self,
            ca_cert_path: Path,
            ca_key_path: Path,
            ca_passphrase: bytes,
            template_name: str,
            subject_dn: str,
            san_list: list,
            validity_days: int,
            out_dir: Path,
            key_type: str = 'rsa',
            key_size: int = 2048
    ) -> dict:
        self.logger.info("=" * 50)
        self.logger.info(f"Issuing {template_name} certificate")
        self.logger.info("=" * 50)

        ca_cert = certificates.load_certificate_pem(ca_cert_path)
        ca_key = crypto_utils.load_encrypted_private_key(ca_key_path, ca_passphrase)

        template = templates.get_template(template_name)

        san_objects = san_utils.parse_san_list(san_list) if san_list else []

        template.validate_san(san_objects)

        self.logger.info(f"Generating {key_type.upper()} key for {template_name}")

        if key_type == 'rsa':
            actual_size = key_size if key_size in [2048, 4096] else 2048
            private_key = crypto_utils.generate_rsa_key(actual_size)
        else:
            actual_size = key_size if key_size in [256, 384] else 256
            private_key = crypto_utils.generate_ecc_key(actual_size)

        subject = crypto_utils.parse_dn_string(subject_dn)

        csr = certificates.create_csr(
            subject_name=subject,
            private_key=private_key,
            key_type=key_type,
            ca=False)

        serial_hex = self.serial_gen.generate_unique()
        serial_number = int(serial_hex, 16)
        self.logger.info(f"Serial number: {serial_hex}")

        cn = subject_dn
        for part in subject_dn.split(','):
            if 'CN=' in part:
                cn = part.split('=')[1].strip()
                break
        cn = cn.replace(' ', '_').replace('/', '_')

        cert_filename = f"{cn}.cert.pem"
        key_filename = f"{cn}.key.pem"
        cert_path = out_dir / cert_filename
        key_path = out_dir / key_filename

        self.logger.info("Signing certificate with CA")
        certificate = certificates.sign_csr(
            csr=csr,
            ca_cert=ca_cert,
            ca_private_key=ca_key,
            serial_number=serial_number,
            validity_days=validity_days,
            key_type=key_type,
            ca_flag=False,
            key_usage=template.key_usage,
            extended_key_usage=template.extended_key_usage,
            san_list=san_objects if san_objects else None)

        self.logger.info(f"Saving private key: {key_path}")
        certificates.save_private_key_pem(private_key, key_path, encrypt=False)
        self.logger.info(f"Saving certificate: {cert_path}")
        certificates.save_certificate_pem(certificate, cert_path)
        if self.db:
            self.logger.info("Inserting certificate into database")
            cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode('utf-8')
            self.db.insert_certificate(
                serial_hex=serial_hex,
                subject=subject_dn,
                issuer=str(ca_cert.subject),
                not_before=certificate.not_valid_before,
                not_after=certificate.not_valid_after,
                cert_pem=cert_pem,
                status="valid")
        self.logger.info("Certificate issued successfully")

        return {
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "serial_number": serial_hex,
            "subject": subject_dn,
            "sans": san_utils.san_list_to_strings(san_objects) if san_objects else []
        }