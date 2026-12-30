"""Unit tests for LMP v1 binary framing, sticky packets, fragmentation, and validation."""

from __future__ import annotations

import socket
import struct
import threading
import time
import unittest

from common.protocol import (
    HEADER_FORMAT,
    MAGIC,
    MAX_PAYLOAD_SIZE,
    MessageType,
    ProtocolError,
    decode_datagram,
    encode_frame,
    recv_frame,
)


def _tcp_pair() -> tuple[socket.socket, socket.socket]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(listener.getsockname())
    server_conn, _ = listener.accept()
    listener.close()
    client.settimeout(3.0)
    server_conn.settimeout(3.0)
    return client, server_conn


class TestProtocolFraming(unittest.TestCase):
    def test_encode_decode_datagram_roundtrip_unicode(self) -> None:
        payload = {"machine_id": "PC-01", "room": "Phòng Lab A101", "seq": 7}
        raw = encode_frame(MessageType.HEARTBEAT, payload)
        msg_type, decoded, total_len = decode_datagram(raw)
        self.assertEqual(msg_type, MessageType.HEARTBEAT)
        self.assertEqual(decoded, payload)
        self.assertEqual(total_len, len(raw))

    def test_tcp_sticky_packets_are_separated(self) -> None:
        client, server = _tcp_pair()
        try:
            f1 = encode_frame(MessageType.REGISTER, {"machine_id": "PC-01"})
            f2 = encode_frame(MessageType.METRICS, {"machine_id": "PC-01", "cpu_percent": 42.5})
            client.sendall(f1 + f2)

            t1, p1, _ = recv_frame(server)
            t2, p2, _ = recv_frame(server)
            self.assertEqual(t1, MessageType.REGISTER)
            self.assertEqual(p1["machine_id"], "PC-01")
            self.assertEqual(t2, MessageType.METRICS)
            self.assertEqual(p2["cpu_percent"], 42.5)
        finally:
            client.close()
            server.close()

    def test_tcp_fragmented_packet_reassembly(self) -> None:
        client, server = _tcp_pair()
        try:
            frame = encode_frame(MessageType.METRICS, {"machine_id": "PC-FRAG", "ram_percent": 65.1})

            def _send_byte_by_byte() -> None:
                for i in range(0, len(frame), 3):
                    client.sendall(frame[i : i + 3])
                    time.sleep(0.002)

            sender = threading.Thread(target=_send_byte_by_byte, daemon=True)
            sender.start()

            msg_type, payload, total_len = recv_frame(server)
            sender.join(timeout=2.0)
            self.assertEqual(msg_type, MessageType.METRICS)
            self.assertEqual(payload["machine_id"], "PC-FRAG")
            self.assertEqual(total_len, len(frame))
        finally:
            client.close()
            server.close()

    def test_clean_eof_raises_eoferror(self) -> None:
        client, server = _tcp_pair()
        try:
            client.close()
            with self.assertRaises(EOFError):
                recv_frame(server)
        finally:
            server.close()

    def test_truncated_frame_raises_protocol_error(self) -> None:
        client, server = _tcp_pair()
        try:
            frame = encode_frame(MessageType.METRICS, {"machine_id": "PC-TRUNC", "cpu": 10})
            client.sendall(frame[:12])
            client.close()
            with self.assertRaises(ProtocolError):
                recv_frame(server)
        finally:
            server.close()

    def test_invalid_magic_version_type_and_size(self) -> None:
        bad_magic = struct.pack(HEADER_FORMAT, b"XX", 1, MessageType.ACK, 2) + b"{}"
        with self.assertRaises(ProtocolError):
            decode_datagram(bad_magic)

        bad_ver = struct.pack(HEADER_FORMAT, MAGIC, 99, MessageType.ACK, 2) + b"{}"
        with self.assertRaises(ProtocolError):
            decode_datagram(bad_ver)

        bad_type = struct.pack(HEADER_FORMAT, MAGIC, 1, 0xEE, 2) + b"{}"
        with self.assertRaises(ProtocolError):
            decode_datagram(bad_type)

        too_big = struct.pack(HEADER_FORMAT, MAGIC, 1, MessageType.METRICS, MAX_PAYLOAD_SIZE + 1)
        with self.assertRaises(ProtocolError):
            decode_datagram(too_big)

        length_mismatch = encode_frame(MessageType.ACK, {"ok": True}) + b"extra"
        with self.assertRaises(ProtocolError):
            decode_datagram(length_mismatch)


if __name__ == "__main__":
    unittest.main()

