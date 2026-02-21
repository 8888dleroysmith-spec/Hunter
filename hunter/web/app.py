"""Flask web interface for Hunter's layered barcode/QR scanner.

Provides a local single-page application (served at http://127.0.0.1:5000/)
that wraps hunter.barcode_qr_scanner.BarcodeQRScanner with a REST API.

Security model
--------------
* Binds to 127.0.0.1 by default — not reachable from outside the machine.
* Raw assembled key material is NEVER included in any HTTP response;
  only masked representations are sent to the browser.
* Uploaded images are saved to mkstemp() paths and deleted immediately
  after scanning, even on error.
* Strict Content-Security-Policy header on every response.
* File uploads are capped at MAX_UPLOAD_BYTES and extension-validated.
* Flask debug mode is OFF by default.
"""

import argparse
import base64
import logging
import os
import tempfile
import threading
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from hunter.barcode_qr_scanner import (
    BarcodeQRScanner,
    LayerStrategy,
    ScanType,
    detect_key_type,
    generate_qr_code,
)

logger = logging.getLogger("hunter.web")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".tiff", ".tif", ".gif"}

VALID_STRATEGIES = {s.value for s in LayerStrategy}
VALID_SCAN_TYPES = {s.name for s in ScanType}

STATIC_DIR = Path(__file__).parent / "static"

# ---------------------------------------------------------------------------
# Global scanner singleton + thread lock
# ---------------------------------------------------------------------------

_scanner = BarcodeQRScanner(strategy=LayerStrategy.CONCATENATE)
_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------


def _layer_dict(layer, scanner: BarcodeQRScanner) -> dict:
    return {
        "layer_index": layer.layer_index,
        "scan_type": layer.scan_type.name,
        "held": layer.held,
        "masked_data": scanner.mask(layer.raw_data),
    }


def _assembled_dict(scanner: BarcodeQRScanner) -> dict:
    count = scanner.layer_count
    if count == 0:
        return {"masked": "", "key_type": "unknown", "available": False}
    raw = scanner.assemble_key()
    if not raw:
        return {"masked": "", "key_type": "unknown", "available": False}
    return {
        "masked": scanner.mask(raw),
        "key_type": detect_key_type(raw),
        "available": True,
    }


def _check_upload(f) -> str | None:
    """Return an error string if the upload is invalid, else None."""
    if not f or not f.filename:
        return "No file attached"
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return (
            f"Unsupported file type '{ext}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )
    if request.content_length and request.content_length > MAX_UPLOAD_BYTES:
        return f"File too large (max {MAX_UPLOAD_BYTES // 1024 // 1024} MB)"
    return None


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app() -> Flask:
    app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="")

    # ------------------------------------------------------------------
    # Security headers on every response
    # ------------------------------------------------------------------

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    # ------------------------------------------------------------------
    # Serve SPA
    # ------------------------------------------------------------------

    @app.route("/")
    def index():
        return send_from_directory(str(STATIC_DIR), "index.html")

    # ------------------------------------------------------------------
    # GET /api/state — full scanner snapshot
    # ------------------------------------------------------------------

    @app.route("/api/state")
    def get_state():
        with _lock:
            layers_data = [_layer_dict(l, _scanner) for l in _scanner.assembler.layers]
            held = _scanner.held_inputs_masked()
            count = _scanner.layer_count
            strategy = _scanner.strategy.value
            assembled = _assembled_dict(_scanner)
        return jsonify(
            strategy=strategy,
            layer_count=count,
            layers=layers_data,
            held_inputs=held,
            assembled=assembled,
        )

    # ------------------------------------------------------------------
    # POST /api/strategy
    # ------------------------------------------------------------------

    @app.route("/api/strategy", methods=["POST"])
    def set_strategy():
        body = request.get_json(force=True, silent=True) or {}
        value = body.get("strategy", "")
        if value not in VALID_STRATEGIES:
            return jsonify(
                ok=False,
                error=(
                    f"Invalid strategy: {value!r}. "
                    f"Valid values: {', '.join(sorted(VALID_STRATEGIES))}"
                ),
            ), 400
        with _lock:
            _scanner.assembler.strategy = LayerStrategy(value)
        return jsonify(ok=True, strategy=value)

    # ------------------------------------------------------------------
    # POST /api/scan/image — upload a barcode or QR image
    # ------------------------------------------------------------------

    @app.route("/api/scan/image", methods=["POST"])
    def scan_image():
        if "file" not in request.files:
            return jsonify(ok=False, error="No file in request"), 400
        f = request.files["file"]
        err = _check_upload(f)
        if err:
            return jsonify(ok=False, error=err), 400

        held = request.form.get("held", "false").lower() == "true"
        ext = os.path.splitext(f.filename)[1].lower() or ".png"
        fd, tmp_path = tempfile.mkstemp(suffix=ext)
        try:
            os.close(fd)
            f.save(tmp_path)
            with _lock:
                layer = _scanner.scan_image(tmp_path, held=held)
        except ImportError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        except Exception as exc:
            logger.exception("scan_image error")
            return jsonify(ok=False, error=str(exc)), 500
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        if layer is None:
            return jsonify(
                ok=False,
                error="No barcode or QR code found in the uploaded image",
            ), 422

        with _lock:
            ld = _layer_dict(layer, _scanner)
        return jsonify(ok=True, layer=ld)

    # ------------------------------------------------------------------
    # POST /api/scan/raw — add a decoded text layer
    # ------------------------------------------------------------------

    @app.route("/api/scan/raw", methods=["POST"])
    def scan_raw():
        body = request.get_json(force=True, silent=True) or {}
        data = body.get("data", "").strip()
        if not data:
            return jsonify(ok=False, error="Missing required field: data"), 400
        scan_type_name = body.get("scan_type", "QR_CODE").upper()
        if scan_type_name not in VALID_SCAN_TYPES:
            return jsonify(
                ok=False,
                error=f"Invalid scan_type: {scan_type_name!r}. Valid: {', '.join(VALID_SCAN_TYPES)}",
            ), 400
        held = bool(body.get("held", False))
        scan_type = ScanType[scan_type_name]
        with _lock:
            layer = _scanner.scan_raw(data, scan_type=scan_type, held=held)
            ld = _layer_dict(layer, _scanner)
        return jsonify(ok=True, layer=ld)

    # ------------------------------------------------------------------
    # POST /api/held — pin a named input
    # ------------------------------------------------------------------

    @app.route("/api/held", methods=["POST"])
    def set_held():
        body = request.get_json(force=True, silent=True) or {}
        key = body.get("key", "").strip()
        value = body.get("value", "")
        if not key or not value:
            return jsonify(ok=False, error="Both 'key' and 'value' are required"), 400
        mask_kwargs = {}
        if "visible_prefix" in body:
            mask_kwargs["visible_prefix"] = int(body["visible_prefix"])
        if "visible_suffix" in body:
            mask_kwargs["visible_suffix"] = int(body["visible_suffix"])
        with _lock:
            _scanner.hold_input(key, value, **mask_kwargs)
            masked = _scanner.held_inputs_masked()[key]
        return jsonify(ok=True, key=key, masked=masked)

    # ------------------------------------------------------------------
    # DELETE /api/held/<key> — release a held input
    # ------------------------------------------------------------------

    @app.route("/api/held/<key>", methods=["DELETE"])
    def release_held(key: str):
        with _lock:
            _scanner.release_input(key)
        return jsonify(ok=True, key=key)

    # ------------------------------------------------------------------
    # GET /api/assemble — return masked assembled key
    # ------------------------------------------------------------------

    @app.route("/api/assemble")
    def assemble():
        with _lock:
            count = _scanner.layer_count
            strategy = _scanner.strategy.value
            ad = _assembled_dict(_scanner)
        return jsonify(
            ok=True,
            masked=ad["masked"],
            key_type=ad["key_type"],
            layer_count=count,
            strategy=strategy,
        )

    # ------------------------------------------------------------------
    # POST /api/reset — clear layers (and optionally held inputs)
    # ------------------------------------------------------------------

    @app.route("/api/reset", methods=["POST"])
    def reset():
        body = request.get_json(force=True, silent=True) or {}
        clear_held = bool(body.get("clear_held", False))
        with _lock:
            _scanner.reset(clear_held=clear_held)
            count = _scanner.layer_count
        return jsonify(ok=True, clear_held=clear_held, layer_count=count)

    # ------------------------------------------------------------------
    # POST /api/generate_qr — generate QR PNG → base64 data URI
    # ------------------------------------------------------------------

    @app.route("/api/generate_qr", methods=["POST"])
    def gen_qr():
        body = request.get_json(force=True, silent=True) or {}
        data = body.get("data", "")
        if not data:
            return jsonify(ok=False, error="Missing required field: data"), 400
        ec = body.get("error_correction", "H").upper()
        if ec not in {"L", "M", "Q", "H"}:
            ec = "H"
        fd, tmp_path = tempfile.mkstemp(suffix=".png")
        try:
            os.close(fd)
            generate_qr_code(data, tmp_path, error_correction=ec)
            with open(tmp_path, "rb") as img_f:
                img_bytes = img_f.read()
        except ImportError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        except Exception as exc:
            logger.exception("generate_qr error")
            return jsonify(ok=False, error=str(exc)), 500
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        b64 = base64.b64encode(img_bytes).decode("ascii")
        return jsonify(ok=True, data_uri=f"data:image/png;base64,{b64}")

    return app


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main() -> None:
    """Entry point for the ``hunter-web`` command."""
    parser = argparse.ArgumentParser(
        prog="hunter-web",
        description="Hunter — web interface for layered barcode/QR key import",
    )
    parser.add_argument(
        "--host", default="127.0.0.1",
        help="Bind address (default: 127.0.0.1 — localhost only)",
    )
    parser.add_argument(
        "--port", type=int, default=5000,
        help="Port to listen on (default: 5000)",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Enable Flask debug/auto-reload (exposes a Python REPL — local use only)",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    if args.debug:
        logger.warning("Debug mode is ON — do not expose this to a network")

    app = create_app()
    print(f"Hunter web interface → http://{args.host}:{args.port}/")
    print("Press Ctrl+C to stop.")
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
