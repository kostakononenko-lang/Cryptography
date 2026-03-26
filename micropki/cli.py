import argparse
import sys
from pathlib import Path

from . import ca
from .database import CertificateDB
from .repository import RepositoryServer
from .logger import setup_logging, get_logger


def read_passphrase(passphrase_file: str) -> bytes:
    try:
        with open(passphrase_file, 'rb') as f:
            passphrase = f.read().strip()
        if not passphrase:
            raise ValueError("Passphrase file is empty")
        return passphrase
    except FileNotFoundError:
        raise FileNotFoundError(f"Passphrase file not found: {passphrase_file}")
    except Exception as e:
        raise Exception(f"Error reading passphrase file: {e}")


def cmd_ca_init(args):
    try:
        if args.key_type == 'rsa' and args.key_size != 4096:
            raise ValueError(f"RSA key size must be 4096, got {args.key_size}")
        if args.key_type == 'ecc' and args.key_size != 384:
            raise ValueError(f"ECC key size must be 384, got {args.key_size}")
        if args.validity_days <= 0:
            raise ValueError(f"Validity days must be positive")
        if not args.subject:
            raise ValueError("Subject cannot be empty")

        logger = setup_logging(args.log_file, args.verbose)
        passphrase = read_passphrase(args.passphrase_file)

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        db = None
        if args.db_path:
            db = CertificateDB(Path(args.db_path))
            db.init_db()

        root_ca = ca.RootCA(out_dir, db)
        result = root_ca.init_ca(
            subject_dn=args.subject,
            key_type=args.key_type,
            key_size=args.key_size,
            passphrase=passphrase,
            validity_days=args.validity_days,
            force=args.force)

        print("\n" + "=" * 60)
        print("✓ Root CA successfully initialized!")
        print("=" * 60)
        print(f"\nOutput directory: {args.out_dir}")
        print(f"  Private key: {result['key_path']}")
        print(f"  Certificate: {result['cert_path']}")
        print(f"  Policy:      {result['policy_path']}")
        print(f"\nCertificate details:")
        print(f"  Subject: {result['subject']}")
        print(f"  Serial:  {result['serial_number']}")
        print(f"  Valid:   {result['not_before']} - {result['not_after']}")
        print("\n" + "=" * 60)

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_ca_issue_intermediate(args):
    try:
        if args.key_type == 'rsa' and args.key_size != 4096:
            raise ValueError(f"RSA key size must be 4096, got {args.key_size}")
        if args.key_type == 'ecc' and args.key_size != 384:
            raise ValueError(f"ECC key size must be 384, got {args.key_size}")

        logger = setup_logging(args.log_file, args.verbose)
        root_pass = read_passphrase(args.root_pass_file)
        inter_pass = read_passphrase(args.passphrase_file)

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        db = None
        if args.db_path:
            db = CertificateDB(Path(args.db_path))
            db.init_db()

        root_ca = ca.RootCA(out_dir, db)
        result = root_ca.create_intermediate_ca(
            root_cert_path=Path(args.root_cert),
            root_key_path=Path(args.root_key),
            root_passphrase=root_pass,
            subject_dn=args.subject,
            key_type=args.key_type,
            key_size=args.key_size,
            passphrase=inter_pass,
            validity_days=args.validity_days,
            path_length=args.pathlen,
            force=args.force)

        print("\n" + "=" * 60)
        print("✓ Intermediate CA successfully created!")
        print("=" * 60)
        print(f"\nOutput directory: {args.out_dir}")
        print(f"  Private key: {result['key_path']}")
        print(f"  Certificate: {result['cert_path']}")
        print(f"\nSubject: {result['subject']}")
        print(f"Serial:  {result['serial_number']}")
        print("\n" + "=" * 60)

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_ca_issue_cert(args):
    try:
        if args.validity_days <= 0:
            raise ValueError("Validity days must be positive")

        logger = setup_logging(args.log_file, args.verbose)
        ca_pass = read_passphrase(args.ca_pass_file)

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        db = None
        if args.db_path:
            db = CertificateDB(Path(args.db_path))
            db.init_db()

        root_ca = ca.RootCA(Path(args.out_dir).parent, db)
        result = root_ca.issue_certificate(
            ca_cert_path=Path(args.ca_cert),
            ca_key_path=Path(args.ca_key),
            ca_passphrase=ca_pass,
            template_name=args.template,
            subject_dn=args.subject,
            san_list=args.san if args.san else [],
            validity_days=args.validity_days,
            out_dir=out_dir)

        print("\n" + "=" * 60)
        print(f"✓ {args.template.capitalize()} certificate successfully issued!")
        print("=" * 60)
        print(f"\nOutput directory: {args.out_dir}")
        print(f"  Certificate: {result['cert_path']}")
        print(f"  Private key: {result['key_path']}")
        print(f"\nSubject: {result['subject']}")
        print(f"Serial:  {result['serial_number']}")
        if result['sans']:
            print(f"SANs:    {', '.join(result['sans'])}")
        print("\n⚠️  Private key is stored UNENCRYPTED!")
        print("=" * 60)

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_db_init(args):
    try:
        logger = setup_logging(args.log_file, args.verbose)

        db_path = Path(args.db_path)
        db = CertificateDB(db_path)
        db.init_db()

        print(f"\n✓ Database initialized: {db_path}")

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_ca_list_certs(args):
    try:
        logger = setup_logging(args.log_file, args.verbose)

        db_path = Path(args.db_path)
        db = CertificateDB(db_path)

        certs = db.list_certificates(
            status=args.status,
            limit=args.limit,
            offset=args.offset)

        if args.format == 'json':
            import json
            print(json.dumps(certs, indent=2, default=str))
        elif args.format == 'csv':
            import csv
            import sys
            writer = csv.writer(sys.stdout)
            writer.writerow(['Serial', 'Subject', 'Not After', 'Status'])
            for cert in certs:
                writer.writerow([
                    cert['serial_hex'],
                    cert['subject'],
                    cert['not_after'],
                    cert['status']])
        else:
            print("\n" + "=" * 100)
            print(f"{'Serial':<20} {'Subject':<40} {'Expires':<20} {'Status':<10}")
            print("=" * 100)
            for cert in certs:
                print(f"{cert['serial_hex'][:16]:<20} "
                      f"{cert['subject'][:40]:<40} "
                      f"{cert['not_after'][:10]:<20} "
                      f"{cert['status']:<10}")
            print("=" * 100)
            print(f"Total: {len(certs)} certificates")

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_ca_show_cert(args):
    try:
        logger = setup_logging(args.log_file, args.verbose)

        db_path = Path(args.db_path)
        db = CertificateDB(db_path)

        cert = db.get_certificate(args.serial)

        if cert:
            if args.format == 'pem':
                print(cert['cert_pem'])
            elif args.format == 'json':
                import json
                print(json.dumps(cert, indent=2, default=str))
            else:
                print(f"\nSerial: {cert['serial_hex']}")
                print(f"Subject: {cert['subject']}")
                print(f"Issuer: {cert['issuer']}")
                print(f"Valid from: {cert['not_before']}")
                print(f"Valid to: {cert['not_after']}")
                print(f"Status: {cert['status']}")
                if cert['revocation_reason']:
                    print(f"Revoked: {cert['revocation_reason']} at {cert['revocation_date']}")
        else:
            print(f"\n✗ Certificate not found: {args.serial}")
            sys.exit(1)

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_repo_serve(args):
    try:
        logger = setup_logging(args.log_file, args.verbose)

        db_path = Path(args.db_path) if args.db_path else None
        cert_dir = Path(args.cert_dir) if args.cert_dir else None

        server = RepositoryServer(
            host=args.host,
            port=args.port,
            db_path=db_path,
            cert_dir=cert_dir)

        server.start()

    except Exception as e:
        print(f"\n✗ Error: {e}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="micropki",
        description="MicroPKI - Minimal PKI Implementation",
        epilog="Use 'micropki <command> -h' for help")
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')

    subparsers = parser.add_subparsers(dest='command', help='Commands', required=True)
    ca_parser = subparsers.add_parser('ca', help='CA operations')
    ca_subparsers = ca_parser.add_subparsers(dest='ca_command', help='CA subcommands', required=True)

    init_parser = ca_subparsers.add_parser('init', help='Initialize Root CA')
    init_parser.add_argument('--subject', required=True, help='Distinguished Name')
    init_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    init_parser.add_argument('--key-size', type=int, default=4096)
    init_parser.add_argument('--passphrase-file', required=True)
    init_parser.add_argument('--out-dir', default='./pki')
    init_parser.add_argument('--validity-days', type=int, default=3650)
    init_parser.add_argument('--db-path', default='./pki/micropki.db', help='Database path')
    init_parser.add_argument('--log-file')
    init_parser.add_argument('--force', action='store_true')

    inter_parser = ca_subparsers.add_parser('issue-intermediate', help='Create Intermediate CA')
    inter_parser.add_argument('--root-cert', required=True, help='Root CA certificate path')
    inter_parser.add_argument('--root-key', required=True, help='Root CA private key path')
    inter_parser.add_argument('--root-pass-file', required=True, help='Root CA passphrase file')
    inter_parser.add_argument('--subject', required=True, help='Intermediate CA subject DN')
    inter_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    inter_parser.add_argument('--key-size', type=int, default=4096)
    inter_parser.add_argument('--passphrase-file', required=True, help='Intermediate CA passphrase file')
    inter_parser.add_argument('--out-dir', default='./pki')
    inter_parser.add_argument('--validity-days', type=int, default=1825)
    inter_parser.add_argument('--pathlen', type=int, default=0, help='Path length constraint')
    inter_parser.add_argument('--db-path', default='./pki/micropki.db', help='Database path')
    inter_parser.add_argument('--log-file')
    inter_parser.add_argument('--force', action='store_true')

    cert_parser = ca_subparsers.add_parser('issue-cert', help='Issue end-entity certificate')
    cert_parser.add_argument('--ca-cert', required=True, help='CA certificate path')
    cert_parser.add_argument('--ca-key', required=True, help='CA private key path')
    cert_parser.add_argument('--ca-pass-file', required=True, help='CA passphrase file')
    cert_parser.add_argument('--template', required=True, choices=['server', 'client', 'code_signing'])
    cert_parser.add_argument('--subject', required=True, help='Subject DN')
    cert_parser.add_argument('--san', action='append', help='SAN (e.g., dns:example.com)')
    cert_parser.add_argument('--out-dir', default='./pki/certs')
    cert_parser.add_argument('--validity-days', type=int, default=365)
    cert_parser.add_argument('--db-path', default='./pki/micropki.db', help='Database path')
    cert_parser.add_argument('--log-file')

    list_parser = ca_subparsers.add_parser('list-certs', help='List certificates')
    list_parser.add_argument('--status', choices=['valid', 'revoked', 'expired'], help='Filter by status')
    list_parser.add_argument('--format', choices=['table', 'json', 'csv'], default='table')
    list_parser.add_argument('--limit', type=int, default=100)
    list_parser.add_argument('--offset', type=int, default=0)
    list_parser.add_argument('--db-path', default='./pki/micropki.db')
    list_parser.add_argument('--log-file')

    show_parser = ca_subparsers.add_parser('show-cert', help='Show certificate by serial')
    show_parser.add_argument('serial', help='Certificate serial number (hex)')
    show_parser.add_argument('--format', choices=['pem', 'json', 'text'], default='text')
    show_parser.add_argument('--db-path', default='./pki/micropki.db')
    show_parser.add_argument('--log-file')

    db_parser = subparsers.add_parser('db', help='Database operations')
    db_subparsers = db_parser.add_subparsers(dest='db_command', required=True)

    db_init_parser = db_subparsers.add_parser('init', help='Initialize database')
    db_init_parser.add_argument('--db-path', default='./pki/micropki.db', help='Database path')
    db_init_parser.add_argument('--log-file')

    repo_parser = subparsers.add_parser('repo', help='Repository operations')
    repo_subparsers = repo_parser.add_subparsers(dest='repo_command', required=True)

    repo_serve_parser = repo_subparsers.add_parser('serve', help='Start repository server')
    repo_serve_parser.add_argument('--host', default='127.0.0.1', help='Bind address')
    repo_serve_parser.add_argument('--port', type=int, default=8080, help='Port number')
    repo_serve_parser.add_argument('--db-path', default='./pki/micropki.db', help='Database path')
    repo_serve_parser.add_argument('--cert-dir', default='./pki/certs', help='Certificate directory')
    repo_serve_parser.add_argument('--log-file', help='Log file path')

    args = parser.parse_args()
    args.verbose = getattr(args, 'verbose', False)

    if args.command == 'db' and args.db_command == 'init':
        cmd_db_init(args)
    elif args.command == 'repo' and args.repo_command == 'serve':
        cmd_repo_serve(args)
    elif args.command == 'ca':
        if args.ca_command == 'init':
            cmd_ca_init(args)
        elif args.ca_command == 'issue-intermediate':
            cmd_ca_issue_intermediate(args)
        elif args.ca_command == 'issue-cert':
            cmd_ca_issue_cert(args)
        elif args.ca_command == 'list-certs':
            cmd_ca_list_certs(args)
        elif args.ca_command == 'show-cert':
            cmd_ca_show_cert(args)
        else:
            parser.print_help()
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == '__main__':
    main()