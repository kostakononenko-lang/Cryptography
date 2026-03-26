import secrets
import time
from typing import Optional

from .database import CertificateDB


class SerialGenerator:
    def __init__(self, db: Optional[CertificateDB] = None):
        self.db = db
        self.counter = 0

    def generate(self) -> int:
        timestamp = int(time.time()) & 0xFFFFFFFF
        random_part = secrets.randbits(32)
        serial = (timestamp << 32) | random_part
        serial = serial & 0xFFFFFFFFFFFFFFFF
        return serial

    def generate_hex(self) -> str:
        serial = self.generate()
        return f"{serial:016x}"

    def generate_unique(self) -> str:
        if not self.db:
            return self.generate_hex()

        max_attempts = 10
        for _ in range(max_attempts):
            serial_hex = self.generate_hex()
            existing = self.db.get_certificate(serial_hex)
            if not existing:
                return serial_hex

        raise RuntimeError("Failed to generate unique serial number after 10 attempts")