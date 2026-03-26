import json
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import threading

from .database import CertificateDB
from .logger import get_logger


class RepositoryHandler(BaseHTTPRequestHandler):
    db: CertificateDB = None
    cert_dir: Path = None

    def log_message(self, format, *args):
        logger = get_logger()
        logger.info(f"[HTTP] {self.address_string()} - {format % args}")

    def send_json_response(self, data: dict, status: int = 200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def send_pem_response(self, pem_data: str, status: int = 200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/x-pem-file')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(pem_data.encode())

    def send_error_response(self, message: str, status: int = 400):
        self.send_response(status)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(message.encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith('/certificate/'):
            serial = path.split('/')[-1]
            self.handle_get_certificate(serial)

        elif path == '/ca/root':
            self.handle_get_ca('root')

        elif path == '/ca/intermediate':
            self.handle_get_ca('intermediate')

        elif path == '/crl':
            self.handle_get_crl()

        elif path == '/health':
            self.send_json_response({'status': 'ok'})

        else:
            self.send_error_response(f'Not found: {path}', 404)

    def handle_get_certificate(self, serial: str):
        try:
            int(serial, 16)
        except ValueError:
            self.send_error_response(f'Invalid serial number: {serial}', 400)
            return

        if not self.db:
            self.send_error_response('Database not configured', 500)
            return

        cert = self.db.get_certificate(serial)
        if cert:
            self.send_pem_response(cert['cert_pem'])
        else:
            self.send_error_response(f'Certificate not found: {serial}', 404)

    def handle_get_ca(self, level: str):
        if not self.cert_dir:
            self.send_error_response('Certificate directory not configured', 500)
            return

        if level == 'root':
            cert_path = self.cert_dir / 'ca.cert.pem'
        elif level == 'intermediate':
            cert_path = self.cert_dir / 'intermediate.cert.pem'
        else:
            self.send_error_response(f'Invalid CA level: {level}', 400)
            return

        if cert_path.exists():
            pem_data = cert_path.read_text()
            self.send_pem_response(pem_data)
        else:
            self.send_error_response(f'CA certificate not found: {level}', 404)

    def handle_get_crl(self):
        self.send_response(501)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(b'CRL generation not yet implemented (Sprint 4)')


class RepositoryServer:
    def __init__(
            self,
            host: str = '127.0.0.1',
            port: int = 8080,
            db_path: Path = None,
            cert_dir: Path = None):
        self.host = host
        self.port = port
        self.db = CertificateDB(db_path) if db_path else None
        self.cert_dir = cert_dir
        self.server = None
        self.logger = get_logger()

    def start(self):
        RepositoryHandler.db = self.db
        RepositoryHandler.cert_dir = self.cert_dir

        self.server = HTTPServer((self.host, self.port), RepositoryHandler)
        self.logger.info(f"Repository server started at http://{self.host}:{self.port}")
        self.logger.info("Endpoints:")
        self.logger.info("  GET /certificate/<serial> - Get certificate by serial")
        self.logger.info("  GET /ca/root - Get Root CA certificate")
        self.logger.info("  GET /ca/intermediate - Get Intermediate CA certificate")
        self.logger.info("  GET /crl - CRL endpoint (placeholder)")
        self.logger.info("  GET /health - Health check")

        try:
            self.server.serve_forever()
        except KeyboardInterrupt:
            self.logger.info("Shutting down repository server...")
            self.server.shutdown()

    def stop(self):
        if self.server:
            self.server.shutdown()