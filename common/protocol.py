"""Lab Monitor Protocol (LMP v1) framing and serialization over TCP and UDP.

Wire format (big-endian network byte order):
    +-------+---------+----------+----------------+---------------------+
    | Magic | Version | MsgType  | PayloadLength  | JSON Payload (UTF-8)|
    |  2 B  |   1 B   |   1 B    |      4 B       |     N bytes         |
    +-------+---------+----------+----------------+---------------------+
    Magic = b"LM", Version = 0x01
"""

from __future__ import annotations

import json
import socket
import struct
from enum import IntEnum
from typing import Any

MAGIC = b"LM"
VERSION = 1
HEADER_FORMAT = "!2sBBI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAX_PAYLOAD_SIZE = 1024 * 1024  # 1 MiB


class MessageType(IntEnum):
    """Supported message types in LMP v1."""

    # TCP messages
    REGISTER = 0x01
    METRICS = 0x02
    ACK = 0x03
    ERROR = 0x04
    GOODBYE = 0x05

    # UDP messages
    HEARTBEAT = 0x10
    HEARTBEAT_ACK = 0x11

    @classmethod
    def label(cls, value: int) -> str:
        """Return a human-readable name for a message type code."""
        try:
            return cls(value).name
        except ValueError:
            return f"UNKNOWN(0x{value:02X})"


class ProtocolError(Exception):
    """Raised when an incoming TCP/UDP packet violates LMP v1 framing."""


def encode_frame(msg_type: int, payload: dict[str, Any]) -> bytes:
    """Serialize a message type and JSON payload into an LMP v1 frame."""
    if not isinstance(payload, dict):
        raise ProtocolError("Payload must be a JSON object (dict)")

    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Payload exceeds maximum allowed size ({len(body)} > {MAX_PAYLOAD_SIZE})")

    header = struct.pack(HEADER_FORMAT, MAGIC, VERSION, int(msg_type), len(body))
    return header + body


def decode_header(header_bytes: bytes) -> tuple[MessageType, int]:
    """Parse and validate an 8-byte LMP v1 header."""
    if len(header_bytes) != HEADER_SIZE:
        raise ProtocolError(f"Invalid header length: expected {HEADER_SIZE}, got {len(header_bytes)}")

    magic, version, raw_type, payload_len = struct.unpack(HEADER_FORMAT, header_bytes)
    if magic != MAGIC:
        raise ProtocolError(f"Invalid magic bytes: {magic!r}")
    if version != VERSION:
        raise ProtocolError(f"Unsupported protocol version: {version}")
    try:
        msg_type = MessageType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"Unknown message type: 0x{raw_type:02X}") from exc

    if payload_len > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Payload too large: {payload_len} bytes")

    return msg_type, payload_len


def decode_payload(payload_bytes: bytes) -> dict[str, Any]:
    """Decode UTF-8 JSON bytes into a dictionary."""
    try:
        decoded = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON payload: {exc}") from exc

    if not isinstance(decoded, dict):
        raise ProtocolError("Decoded JSON payload must be an object")
    return decoded


def decode_datagram(data: bytes) -> tuple[MessageType, dict[str, Any], int]:
    """Decode a full LMP v1 frame from a UDP datagram.

    Returns (msg_type, payload_dict, total_bytes).
    """
    if len(data) < HEADER_SIZE:
        raise ProtocolError(f"Datagram shorter than header ({len(data)} < {HEADER_SIZE})")

    msg_type, payload_len = decode_header(data[:HEADER_SIZE])
    expected_total = HEADER_SIZE + payload_len
    if len(data) != expected_total:
        raise ProtocolError(
            f"Datagram length mismatch: header declares {expected_total} bytes, got {len(data)}"
        )

    payload = decode_payload(data[HEADER_SIZE:])
    return msg_type, payload, expected_total


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a TCP socket.

    Raises EOFError if the peer closed cleanly before any byte of the chunk arrived.
    Raises ProtocolError if the connection closed mid-chunk.
    """
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            if not chunks:
                raise EOFError("Peer closed TCP connection cleanly")
            raise ProtocolError(f"Unexpected EOF after reading {n - remaining}/{n} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> tuple[MessageType, dict[str, Any], int]:
    """Read and decode one complete LMP v1 frame from a TCP socket.

    Returns (msg_type, payload_dict, total_frame_bytes).
    """
    header_bytes = recv_exact(sock, HEADER_SIZE)
    msg_type, payload_len = decode_header(header_bytes)
    payload_bytes = recv_exact(sock, payload_len) if payload_len > 0 else b"{}"
    payload = decode_payload(payload_bytes)
    return msg_type, payload, HEADER_SIZE + payload_len


def send_frame(sock: socket.socket, msg_type: int, payload: dict[str, Any]) -> int:
    """Encode and transmit an entire LMP v1 frame over a TCP socket."""
    frame = encode_frame(msg_type, payload)
    sock.sendall(frame)
    return len(frame)

