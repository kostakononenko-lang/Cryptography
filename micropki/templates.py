from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes


class CertificateTemplate:

    def __init__(self, name, key_usage, extended_key_usage, require_san=False, allowed_san_types=None):
        self.name = name
        self.key_usage = key_usage
        self.extended_key_usage = extended_key_usage
        self.require_san = require_san
        self.allowed_san_types = allowed_san_types or []

    def validate_san(self, san_list):
        if self.require_san and not san_list:
            raise ValueError(f"{self.name} certificate requires at least one SAN")

        for san in san_list:
            san_type = type(san).__name__
            if san_type not in self.allowed_san_types:
                raise ValueError(f"{self.name} certificate does not allow {san_type}")

SERVER_TEMPLATE = CertificateTemplate(
    name="server",
    key_usage={
        'digital_signature': True,
        'key_encipherment': True,
        'key_agreement': False,
        'key_cert_sign': False,
        'crl_sign': False
    },
    extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
    require_san=True,
    allowed_san_types=['DNSName', 'IPAddress'])

CLIENT_TEMPLATE = CertificateTemplate(
    name="client",
    key_usage={
        'digital_signature': True,
        'key_encipherment': False,
        'key_agreement': True,
        'key_cert_sign': False,
        'crl_sign': False
    },
    extended_key_usage=[ExtendedKeyUsageOID.CLIENT_AUTH],
    require_san=False,
    allowed_san_types=['DNSName', 'RFC822Name'])

CODE_SIGNING_TEMPLATE = CertificateTemplate(
    name="code_signing",
    key_usage={
        'digital_signature': True,
        'key_encipherment': False,
        'key_agreement': False,
        'key_cert_sign': False,
        'crl_sign': False
    },
    extended_key_usage=[ExtendedKeyUsageOID.CODE_SIGNING],
    require_san=False,
    allowed_san_types=['DNSName', 'UniformResourceIdentifier'])


def get_template(template_name: str) -> CertificateTemplate:
    templates = {
        'server': SERVER_TEMPLATE,
        'client': CLIENT_TEMPLATE,
        'code_signing': CODE_SIGNING_TEMPLATE
    }

    if template_name not in templates:
        raise ValueError(f"Unknown template: {template_name}. Use: server, client, code_signing")

    return templates[template_name]