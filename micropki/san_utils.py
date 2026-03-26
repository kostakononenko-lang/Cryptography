import ipaddress
from cryptography import x509

def parse_san(san_string: str) -> x509.GeneralName:
    if ':' not in san_string:
        raise ValueError(f"Invalid SAN format: {san_string}. Use type:value")

    san_type, value = san_string.split(':', 1)
    san_type = san_type.lower().strip()
    value = value.strip()

    if san_type == 'dns':
        return x509.DNSName(value)
    elif san_type == 'ip':
        try:
            ip = ipaddress.ip_address(value)
            return x509.IPAddress(ip)
        except ValueError:
            raise ValueError(f"Invalid IP address: {value}")
    elif san_type == 'email':
        return x509.RFC822Name(value)
    elif san_type == 'uri':
        return x509.UniformResourceIdentifier(value)
    else:
        raise ValueError(f"Unsupported SAN type: {san_type}. Use: dns, ip, email, uri")


def parse_san_list(san_args: list) -> list:
    san_list = []
    for san in san_args:
        san_list.append(parse_san(san))
    return san_list


def san_list_to_strings(san_list: list) -> list:
    result = []
    for san in san_list:
        if isinstance(san, x509.DNSName):
            result.append(f"dns:{san.value}")
        elif isinstance(san, x509.IPAddress):
            result.append(f"ip:{san.value}")
        elif isinstance(san, x509.RFC822Name):
            result.append(f"email:{san.value}")
        elif isinstance(san, x509.UniformResourceIdentifier):
            result.append(f"uri:{san.value}")
    return result