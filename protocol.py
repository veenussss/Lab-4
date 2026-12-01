"""Bounded, length-prefixed TCP exchange for get_certificate only."""

import json
import socket
import struct

from errors import ClientError


def recv_exact(sock, n: int) -> bytes:
    if type(n) is not int or n < 0:
        raise ClientError("protocol", "Invalid receive length.")
    data = bytearray()
    try:
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise ClientError("network", "Connection closed before the reply was complete.")
            data.extend(chunk)
    except TimeoutError:
        raise ClientError("network", "Server connection timed out.") from None
    except OSError:
        raise ClientError("network", "Server connection failed while receiving the reply.") from None
    return bytes(data)


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError


def get_certificate(host, port, default_username, recipient_username, timeout=30,
                    max_header_bytes=1000, max_payload_bytes=1048576) -> bytes | None:
    header = {
        "type": "get_certificate", "username": default_username,
        "cert_username": recipient_username, "payload_len": 0,
    }
    encoded = json.dumps(header, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_header_bytes:
        raise ClientError("protocol", "Request header exceeds the size limit.")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack(">I", len(encoded)) + encoded)
            length = struct.unpack(">I", recv_exact(sock, 4))[0]
            if not 1 <= length <= max_header_bytes:
                raise ClientError("protocol", "Invalid response header length.")
            try:
                reply = json.loads(recv_exact(sock, length).decode("utf-8"),
                                   object_pairs_hook=_json_object, parse_constant=_reject_constant)
                if not isinstance(reply, dict):
                    raise ValueError
            except (ValueError, UnicodeError, RecursionError):
                raise ClientError("protocol", "Invalid response JSON header.") from None
            payload_len = reply.get("payload_len", 0)
            if type(payload_len) is not int or not 0 <= payload_len <= max_payload_bytes:
                raise ClientError("protocol", "Invalid response payload length.")
            payload = recv_exact(sock, payload_len)
    except TimeoutError:
        raise ClientError("network", "Server connection timed out.") from None
    except OSError:
        raise ClientError("network", "Cannot complete the server connection.") from None

    if reply.get("type") == "certificate_result" and payload:
        return payload
    if reply.get("type") == "error" and not payload and isinstance(reply.get("detail"), str):
        if reply["detail"] == "no certificate for that user":
            return None
        raise ClientError("server", "Server could not process the request.")
    raise ClientError("protocol", "Unexpected or inconsistent server response.")
