"""Layered barcode and QR code scanning with masking and held-input support.

Workflow
--------
1. Scan a *barcode* (1-D symbol: Code128, Code39, EAN-13, …) — this
   provides one data *layer*, often a mask key or a partial key fragment.
2. Scan a *QR code* (2-D symbol) — this provides a second layer.
3. The two layers are combined via a configurable strategy
   (concatenation, interleaving, or XOR) to reconstruct the original value
   (e.g. a WIF private key or BIP39 mnemonic phrase).
4. All sensitive values are *masked* on display — only the first and last
   few characters are visible; the rest are replaced with ``*``.
5. *Held* inputs (recovery address, fee rate, …) persist across multiple
   scan sessions so they never need to be re-entered.

Why layer barcode + QR?
-----------------------
Neither scan alone contains the complete key.  Physical security requires
possession of *both* encoded objects (e.g. a printed sheet and a hardware
token), providing a simple offline two-factor input mechanism.

Key-splitting strategies
------------------------
CONCATENATE  barcode_data + qr_data  (default; useful for split mnemonics)
INTERLEAVE   chars alternate: b[0] q[0] b[1] q[1] …  (equal-length splits)
XOR          barcode XOR qr on raw bytes  (strongest — XOR cancels completely)
REPLACE      latest layer wins  (simple override; useful for correction scans)
"""

import logging
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Dict, List, Optional

logger = logging.getLogger("hunter.scanner")


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class ScanType(Enum):
    BARCODE = auto()
    QR_CODE = auto()


class LayerStrategy(Enum):
    CONCATENATE = "concatenate"
    INTERLEAVE = "interleave"
    XOR = "xor"
    REPLACE = "replace"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ScanLayer:
    """A single scan result that forms one layer of the assembled value."""
    scan_type: ScanType
    raw_data: str
    layer_index: int
    held: bool = False  # held layers are preserved across reset() calls


@dataclass
class MaskedValue:
    """Wraps a sensitive string and produces a redacted display version.

    Only the first ``visible_prefix`` and last ``visible_suffix`` characters
    are shown; everything in between is replaced with ``mask_char``.

    Example::

        mv = MaskedValue("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn")
        print(mv.masked())
        # KwDi*******************************************Wn
    """
    raw: str
    mask_char: str = "*"
    visible_prefix: int = 4
    visible_suffix: int = 4

    def masked(self) -> str:
        total_visible = self.visible_prefix + self.visible_suffix
        if len(self.raw) <= total_visible:
            # Short values: mask everything to avoid leaking length info.
            return self.mask_char * len(self.raw)
        prefix = self.raw[: self.visible_prefix]
        suffix = self.raw[-self.visible_suffix :]
        hidden_len = len(self.raw) - total_visible
        return f"{prefix}{self.mask_char * hidden_len}{suffix}"

    def __repr__(self) -> str:  # never leak raw in repr
        return f"MaskedValue(masked={self.masked()!r})"


# ---------------------------------------------------------------------------
# Layer assembler
# ---------------------------------------------------------------------------

class LayeredKeyAssembler:
    """Combines scan layers into a single key value using a chosen strategy.

    Held inputs are name-keyed values that survive ``reset()`` calls and
    are never included in the assembled key — they are metadata that should
    remain constant across scan sessions (e.g. recovery address, fee rate).
    """

    def __init__(self, strategy: LayerStrategy = LayerStrategy.CONCATENATE) -> None:
        self.strategy = strategy
        self.layers: List[ScanLayer] = []
        self._held_inputs: Dict[str, MaskedValue] = {}

    # ------------------------------------------------------------------
    # Layer management
    # ------------------------------------------------------------------

    def add_layer(self, layer: ScanLayer) -> None:
        """Append a new scan layer."""
        self.layers.append(layer)

    def hold_input(self, key: str, value: str, **mask_kwargs) -> None:
        """Pin a named value so it persists across reset() calls.

        Args:
            key: Logical name (e.g. "recovery_address", "fee_rate").
            value: The constant value to hold.
            **mask_kwargs: Forwarded to MaskedValue (visible_prefix, etc.).
        """
        self._held_inputs[key] = MaskedValue(value, **mask_kwargs)
        logger.debug("Held input %r = %s", key, self._held_inputs[key].masked())

    def release_input(self, key: str) -> None:
        """Remove a previously held input."""
        self._held_inputs.pop(key, None)

    def get_held_input(self, key: str) -> Optional[str]:
        """Return the raw value of a held input, or None."""
        mv = self._held_inputs.get(key)
        return mv.raw if mv else None

    def held_inputs_masked(self) -> Dict[str, str]:
        """Return all held input names → masked display strings."""
        return {k: v.masked() for k, v in self._held_inputs.items()}

    # ------------------------------------------------------------------
    # Assembly
    # ------------------------------------------------------------------

    def assemble(self) -> str:
        """Combine all non-held layers using the configured strategy."""
        active = [l for l in self.layers if not l.held]
        if not active:
            return ""

        if self.strategy == LayerStrategy.CONCATENATE:
            return "".join(l.raw_data for l in active)

        if self.strategy == LayerStrategy.INTERLEAVE:
            return self._interleave(active)

        if self.strategy == LayerStrategy.XOR:
            return self._xor_layers(active)

        if self.strategy == LayerStrategy.REPLACE:
            return active[-1].raw_data

        return ""  # unreachable

    # ------------------------------------------------------------------
    # Strategy implementations
    # ------------------------------------------------------------------

    @staticmethod
    def _interleave(layers: List[ScanLayer]) -> str:
        """Interleave characters from all layers round-robin.

        Example with two equal layers "ABC" and "xyz":
            result → "AxByCz"
        """
        if not layers:
            return ""
        max_len = max(len(l.raw_data) for l in layers)
        chars: List[str] = []
        for i in range(max_len):
            for layer in layers:
                if i < len(layer.raw_data):
                    chars.append(layer.raw_data[i])
        return "".join(chars)

    @staticmethod
    def _xor_layers(layers: List[ScanLayer]) -> str:
        """XOR corresponding bytes across all layers.

        Attempts hex decoding first; falls back to UTF-8 byte XOR.
        The result is returned as a lowercase hex string.
        """
        if not layers:
            return ""

        # Try hex decoding
        try:
            byte_arrays = [bytes.fromhex(l.raw_data) for l in layers]
        except ValueError:
            # Fall back to raw UTF-8 bytes
            byte_arrays = [l.raw_data.encode("utf-8") for l in layers]

        max_len = max(len(b) for b in byte_arrays)
        result = bytearray(max_len)
        for ba in byte_arrays:
            for i, byte in enumerate(ba):
                result[i] ^= byte
        return result.hex()

    # ------------------------------------------------------------------
    # Reset
    # ------------------------------------------------------------------

    def reset(self, clear_held: bool = False) -> None:
        """Remove scan layers, optionally clearing held inputs too."""
        held = {} if clear_held else dict(self._held_inputs)
        self.layers = []
        self._held_inputs = held


# ---------------------------------------------------------------------------
# High-level scanner
# ---------------------------------------------------------------------------

class BarcodeQRScanner:
    """Scans barcodes and QR codes, manages layers, and masks sensitive output.

    Optional dependencies
    ---------------------
    * ``pyzbar`` + ``Pillow`` — required for :meth:`scan_image`
    * ``qrcode[pil]``         — required for :func:`generate_qr_code`

    Install with::

        pip install pyzbar Pillow "qrcode[pil]"

    The scanner works without these packages when using :meth:`scan_raw` only
    (programmatic or manual-entry mode).
    """

    def __init__(
        self,
        strategy: LayerStrategy = LayerStrategy.CONCATENATE,
        assembler: Optional[LayeredKeyAssembler] = None,
    ) -> None:
        self.assembler = assembler or LayeredKeyAssembler(strategy)
        self._scan_count = 0
        self._has_pyzbar = self._probe_pyzbar()

    # ------------------------------------------------------------------
    # Dependency check
    # ------------------------------------------------------------------

    @staticmethod
    def _probe_pyzbar() -> bool:
        try:
            import pyzbar.pyzbar  # noqa: F401
            from PIL import Image  # noqa: F401
            return True
        except ImportError:
            logger.debug("pyzbar/Pillow not installed; image scanning unavailable")
            return False

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def scan_image(self, image_path: str, held: bool = False) -> Optional[ScanLayer]:
        """Decode a barcode or QR code from an image file.

        The first recognised symbol in the image is used.  Its type is
        detected automatically (QR_CODE vs BARCODE).

        Args:
            image_path: Path to a PNG, JPEG, or other Pillow-supported image.
            held: If True, this layer survives ``reset()`` calls.

        Returns:
            The :class:`ScanLayer` added, or ``None`` if no symbol was found.

        Raises:
            ImportError: If pyzbar or Pillow are not installed.
        """
        if not self._has_pyzbar:
            raise ImportError(
                "Image scanning requires pyzbar and Pillow.\n"
                "Install them with: pip install pyzbar Pillow"
            )

        from PIL import Image
        from pyzbar import pyzbar

        img = Image.open(image_path)
        codes = pyzbar.decode(img)

        if not codes:
            logger.warning("No barcode or QR code found in %s", image_path)
            return None

        code = codes[0]
        scan_type = ScanType.QR_CODE if code.type == "QRCODE" else ScanType.BARCODE
        raw_data = code.data.decode("utf-8", errors="replace")

        return self._add_layer(raw_data, scan_type, held)

    def scan_raw(
        self,
        data: str,
        scan_type: ScanType = ScanType.QR_CODE,
        held: bool = False,
    ) -> ScanLayer:
        """Add a raw string value as a scan layer.

        Use this when the data is already decoded (e.g. from a hardware
        scanner, manual entry, or a unit test).

        Args:
            data: The decoded string payload.
            scan_type: Logical type for the layer (BARCODE or QR_CODE).
            held: If True, this layer survives ``reset()`` calls.

        Returns:
            The :class:`ScanLayer` added.
        """
        return self._add_layer(data, scan_type, held)

    def _add_layer(
        self, raw_data: str, scan_type: ScanType, held: bool
    ) -> ScanLayer:
        layer = ScanLayer(
            scan_type=scan_type,
            raw_data=raw_data,
            layer_index=self._scan_count,
            held=held,
        )
        self._scan_count += 1
        self.assembler.add_layer(layer)
        logger.info(
            "Layer %d added (%s%s): %s",
            layer.layer_index,
            scan_type.name,
            " [held]" if held else "",
            MaskedValue(raw_data).masked(),
        )
        return layer

    # ------------------------------------------------------------------
    # Assembly & masking
    # ------------------------------------------------------------------

    def assemble_key(self) -> str:
        """Return the assembled key from all non-held layers."""
        return self.assembler.assemble()

    def mask(
        self,
        value: str,
        visible_prefix: int = 4,
        visible_suffix: int = 4,
    ) -> str:
        """Return a masked display string for any sensitive value."""
        return MaskedValue(
            value,
            visible_prefix=visible_prefix,
            visible_suffix=visible_suffix,
        ).masked()

    # ------------------------------------------------------------------
    # Held inputs proxy
    # ------------------------------------------------------------------

    def hold_input(self, key: str, value: str, **mask_kwargs) -> None:
        """Pin a named configuration value across scan sessions."""
        self.assembler.hold_input(key, value, **mask_kwargs)

    def release_input(self, key: str) -> None:
        """Release a previously held input."""
        self.assembler.release_input(key)

    def get_held_input(self, key: str) -> Optional[str]:
        """Return the raw value of a held input, or None."""
        return self.assembler.get_held_input(key)

    def held_inputs_masked(self) -> Dict[str, str]:
        """Return all held inputs with masked values for display."""
        return self.assembler.held_inputs_masked()

    # ------------------------------------------------------------------
    # Session management
    # ------------------------------------------------------------------

    def reset(self, clear_held: bool = False) -> None:
        """Clear scan layers, keeping held inputs unless clear_held=True."""
        self.assembler.reset(clear_held=clear_held)
        self._scan_count = 0
        logger.debug("Scanner reset (clear_held=%s)", clear_held)

    @property
    def layer_count(self) -> int:
        """Total number of active layers (including held)."""
        return len(self.assembler.layers)

    @property
    def strategy(self) -> LayerStrategy:
        return self.assembler.strategy


# ---------------------------------------------------------------------------
# QR code generation helper
# ---------------------------------------------------------------------------

def generate_qr_code(data: str, output_path: str, error_correction: str = "H") -> None:
    """Write a QR code image encoding *data* to *output_path*.

    Args:
        data: The string to encode.
        output_path: Destination file path (PNG recommended).
        error_correction: One of L / M / Q / H  (H = ~30 % recovery capacity).

    Raises:
        ImportError: If the ``qrcode[pil]`` package is not installed.
    """
    try:
        import qrcode
        import qrcode.constants
    except ImportError:
        raise ImportError(
            "QR code generation requires the qrcode package.\n"
            "Install with: pip install 'qrcode[pil]'"
        )

    ec_map = {
        "L": qrcode.constants.ERROR_CORRECT_L,
        "M": qrcode.constants.ERROR_CORRECT_M,
        "Q": qrcode.constants.ERROR_CORRECT_Q,
        "H": qrcode.constants.ERROR_CORRECT_H,
    }
    ec = ec_map.get(error_correction.upper(), qrcode.constants.ERROR_CORRECT_H)

    qr = qrcode.QRCode(error_correction=ec)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(output_path)
    logger.info("QR code saved to %s", output_path)


# ---------------------------------------------------------------------------
# Key-type auto-detection helper
# ---------------------------------------------------------------------------

def detect_key_type(data: str) -> str:
    """Heuristically detect the key type encoded in *data*.

    Returns one of: ``"wif"``, ``"hex"``, ``"mnemonic"``, or ``"unknown"``.
    """
    data = data.strip()

    # WIF: starts with 5, K, or L and is base58-encoded (~51–52 chars)
    if data and data[0] in ("5", "K", "L") and 50 <= len(data) <= 53:
        return "wif"

    # Hex private key: 64 lowercase hex characters
    if len(data) == 64:
        try:
            int(data, 16)
            return "hex"
        except ValueError:
            pass

    # BIP39 mnemonic: 12, 15, 18, 21, or 24 words
    words = data.split()
    if len(words) in (12, 15, 18, 21, 24):
        return "mnemonic"

    return "unknown"
