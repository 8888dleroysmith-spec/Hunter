"""USB tether module for remote node connection.

Enables a device (e.g., a mobile phone or air-gapped machine) to
communicate with a PC running Bitcoin Core over a serial/USB link.

Protocol:
  - JSON-based request/response over serial
  - Each message is a single JSON line terminated by newline
  - The PC side runs a "bridge" that proxies requests to Bitcoin Core RPC
  - The device side sends RPC-like commands and receives results

This allows the Hunter recovery engine to scan and build transactions
using a remote node without direct network access.
"""

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from hunter.config import HunterConfig

logger = logging.getLogger("hunter.tether")


# ---------------------------------------------------------------------------
# Message protocol
# ---------------------------------------------------------------------------

@dataclass
class TetherMessage:
    """A single message in the tether protocol."""
    msg_type: str      # "request" | "response" | "error" | "ping" | "pong"
    method: str = ""   # RPC method name (for requests)
    params: list = None
    result: Any = None
    error: str = ""
    msg_id: int = 0

    def __post_init__(self):
        if self.params is None:
            self.params = []

    def to_json(self) -> str:
        return json.dumps({
            "type": self.msg_type,
            "method": self.method,
            "params": self.params,
            "result": self.result,
            "error": self.error,
            "id": self.msg_id,
        })

    @classmethod
    def from_json(cls, line: str) -> "TetherMessage":
        data = json.loads(line.strip())
        return cls(
            msg_type=data.get("type", ""),
            method=data.get("method", ""),
            params=data.get("params", []),
            result=data.get("result"),
            error=data.get("error", ""),
            msg_id=data.get("id", 0),
        )


# ---------------------------------------------------------------------------
# Device-side client (sends requests over serial to the PC bridge)
# ---------------------------------------------------------------------------

class TetherClient:
    """Client that sends RPC requests over a serial/USB connection.

    Used on the recovery device to communicate with a remote Bitcoin Core
    node via the PC-side bridge.
    """

    def __init__(self, config: HunterConfig):
        self.config = config
        self._serial = None
        self._msg_counter = 0
        self._timeout = 30  # seconds

    def connect(self) -> bool:
        """Open the serial connection."""
        try:
            import serial
        except ImportError:
            logger.error("pyserial not installed — pip install pyserial")
            return False

        port = self.config.serial_port
        baud = self.config.serial_baud

        if not port:
            logger.error("No serial port configured")
            return False

        try:
            self._serial = serial.Serial(
                port=port,
                baudrate=baud,
                timeout=self._timeout,
                write_timeout=self._timeout,
            )
            logger.info("Tether connected: %s @ %d baud", port, baud)

            # Handshake — send ping and wait for pong
            if not self._handshake():
                logger.error("Tether handshake failed")
                return False

            return True
        except Exception as e:
            logger.error("Failed to open serial port %s: %s", port, e)
            return False

    def disconnect(self) -> None:
        if self._serial and self._serial.is_open:
            self._serial.close()
            logger.info("Tether disconnected")

    def _handshake(self) -> bool:
        """Perform a ping/pong handshake to verify the bridge is alive."""
        msg = TetherMessage(msg_type="ping", msg_id=0)
        self._send(msg)
        response = self._receive()
        if response and response.msg_type == "pong":
            logger.info("Tether handshake OK")
            return True
        return False

    def _send(self, msg: TetherMessage) -> None:
        line = msg.to_json() + "\n"
        self._serial.write(line.encode("utf-8"))
        self._serial.flush()

    def _receive(self) -> Optional[TetherMessage]:
        try:
            line = self._serial.readline().decode("utf-8")
            if line:
                return TetherMessage.from_json(line)
        except Exception as e:
            logger.error("Tether receive error: %s", e)
        return None

    def rpc_call(self, method: str, *params: Any) -> Any:
        """Send an RPC request over the tether and return the result."""
        self._msg_counter += 1
        request = TetherMessage(
            msg_type="request",
            method=method,
            params=list(params),
            msg_id=self._msg_counter,
        )

        self._send(request)
        response = self._receive()

        if response is None:
            raise ConnectionError("No response from tether bridge")
        if response.msg_type == "error":
            raise RuntimeError(f"Tether RPC error: {response.error}")
        if response.msg_id != request.msg_id:
            raise RuntimeError("Tether message ID mismatch")

        return response.result

    # ------------------------------------------------------------------
    # Convenience methods mirroring BitcoinRPC
    # ------------------------------------------------------------------

    def get_blockchain_info(self) -> Dict[str, Any]:
        return self.rpc_call("getblockchaininfo")

    def scan_txout_set(self, descriptors: List[str]) -> Dict[str, Any]:
        return self.rpc_call("scantxoutset", "start", descriptors)

    def send_raw_transaction(self, hex_tx: str) -> str:
        return self.rpc_call("sendrawtransaction", hex_tx)

    def test_mempool_accept(self, rawtxs: List[str]) -> List[Dict[str, Any]]:
        return self.rpc_call("testmempoolaccept", rawtxs)


# ---------------------------------------------------------------------------
# PC-side bridge (receives requests from device, proxies to Bitcoin Core)
# ---------------------------------------------------------------------------

class TetherBridge:
    """Bridge that runs on the PC, proxying serial requests to Bitcoin Core RPC.

    Usage:
        bridge = TetherBridge(config)
        bridge.run()  # blocks, serving requests until interrupted
    """

    def __init__(self, config: HunterConfig):
        self.config = config
        self._serial = None
        self._rpc = None

    def run(self) -> None:
        """Main loop: listen for serial requests and proxy to RPC."""
        import serial
        from hunter.rpc_client import BitcoinRPC

        self._rpc = BitcoinRPC(self.config)
        port = self.config.serial_port
        baud = self.config.serial_baud

        self._serial = serial.Serial(
            port=port,
            baudrate=baud,
            timeout=1,
        )

        logger.info("Tether bridge running on %s @ %d baud", port, baud)
        logger.info("Proxying to Bitcoin Core RPC at %s:%d",
                     self.config.rpc_host, self.config.rpc_port)

        try:
            while True:
                try:
                    line = self._serial.readline().decode("utf-8").strip()
                    if not line:
                        continue

                    msg = TetherMessage.from_json(line)

                    if msg.msg_type == "ping":
                        response = TetherMessage(msg_type="pong", msg_id=msg.msg_id)
                    elif msg.msg_type == "request":
                        response = self._handle_request(msg)
                    else:
                        response = TetherMessage(
                            msg_type="error",
                            error=f"Unknown message type: {msg.msg_type}",
                            msg_id=msg.msg_id,
                        )

                    out = response.to_json() + "\n"
                    self._serial.write(out.encode("utf-8"))
                    self._serial.flush()

                except json.JSONDecodeError as e:
                    logger.warning("Invalid JSON from device: %s", e)
                except Exception as e:
                    logger.error("Bridge error: %s", e)

        except KeyboardInterrupt:
            logger.info("Bridge shutting down")
        finally:
            if self._serial and self._serial.is_open:
                self._serial.close()

    def _handle_request(self, msg: TetherMessage) -> TetherMessage:
        """Execute an RPC call and return the response."""
        # Allowlist of safe RPC methods
        ALLOWED_METHODS = {
            "getblockchaininfo",
            "getblockcount",
            "getblockhash",
            "getblock",
            "getrawtransaction",
            "scantxoutset",
            "sendrawtransaction",
            "testmempoolaccept",
            "estimatesmartfee",
            "getnetworkinfo",
        }

        if msg.method not in ALLOWED_METHODS:
            return TetherMessage(
                msg_type="error",
                error=f"Method not allowed: {msg.method}",
                msg_id=msg.msg_id,
            )

        try:
            result = self._rpc.call(msg.method, *msg.params)
            return TetherMessage(
                msg_type="response",
                result=result,
                msg_id=msg.msg_id,
            )
        except Exception as e:
            return TetherMessage(
                msg_type="error",
                error=str(e),
                msg_id=msg.msg_id,
            )
