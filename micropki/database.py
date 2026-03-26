import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from .logger import get_logger


class CertificateDB:

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.logger = get_logger()

    def init_db(self) -> None:
        """Initialize database schema."""
        self.logger.info(f"Initializing database: {self.db_path}")

        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS certificates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    serial_hex TEXT UNIQUE NOT NULL,
                    subject TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    not_before TEXT NOT NULL,
                    not_after TEXT NOT NULL,
                    cert_pem TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revocation_reason TEXT,
                    revocation_date TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_serial_hex 
                ON certificates(serial_hex)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_status 
                ON certificates(status)
            """)

            conn.commit()

        self.logger.info("Database initialized successfully")

    def insert_certificate(
            self,
            serial_hex: str,
            subject: str,
            issuer: str,
            not_before: datetime,
            not_after: datetime,
            cert_pem: str,
            status: str = "valid"
    ) -> int:
        self.logger.info(f"Inserting certificate: {serial_hex}")

        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO certificates (
                        serial_hex, subject, issuer, not_before, not_after,
                        cert_pem, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    serial_hex,
                    subject,
                    issuer,
                    not_before.isoformat(),
                    not_after.isoformat(),
                    cert_pem,
                    status,
                    datetime.now(timezone.utc).isoformat()
                ))
                conn.commit()
                return cursor.lastrowid

        except sqlite3.IntegrityError as e:
            self.logger.error(f"Duplicate serial number: {serial_hex}")
            raise ValueError(f"Duplicate serial number: {serial_hex}") from e

    def get_certificate(self, serial_hex: str) -> Optional[Dict[str, Any]]:
        self.logger.info(f"Retrieving certificate: {serial_hex}")

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM certificates WHERE serial_hex = ?",
                (serial_hex.lower(),))
            row = cursor.fetchone()

            if row:
                return dict(row)
            return None

    def list_certificates(
            self,
            status: Optional[str] = None,
            limit: int = 100,
            offset: int = 0
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM certificates"
        params = []

        if status:
            query += " WHERE status = ?"
            params.append(status)

        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(query, params)

            return [dict(row) for row in cursor.fetchall()]

    def update_status(
            self,
            serial_hex: str,
            status: str,
            reason: Optional[str] = None
    ) -> bool:

        self.logger.info(f"Updating status for {serial_hex}: {status}")

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()

            if status == "revoked":
                cursor.execute("""
                    UPDATE certificates 
                    SET status = ?, revocation_reason = ?, revocation_date = ?
                    WHERE serial_hex = ?
                """, (status, reason, datetime.now(timezone.utc).isoformat(), serial_hex.lower()))
            else:
                cursor.execute("""
                    UPDATE certificates 
                    SET status = ?
                    WHERE serial_hex = ?
                """, (status, serial_hex.lower()))

            conn.commit()
            return cursor.rowcount > 0

    def get_revoked_certificates(self) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM certificates 
                WHERE status = 'revoked'
                ORDER BY revocation_date DESC
            """)
            return [dict(row) for row in cursor.fetchall()]