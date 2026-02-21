"""Hunter web interface — Flask wrapper for the barcode/QR scanner module."""

from .app import create_app

__all__ = ["create_app"]
