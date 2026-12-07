import secrets
import socket
import struct
import time
from datetime import datetime, timezone

from modules.discovery import HEADER, LIST_IDENTITY, MAX_PAYLOAD, validate_target


class ProtocolError(ValueError):
    pass


class EncapsulationStatus(ProtocolError):
    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__(f'Encapsulation status 0x{status:08X}; not a vulnerability verdict.')


class EIPConnection:
    def __init__(self, target: str, timeout: float = 3.0) -> None:
        self.target = validate_target(target)
        if not 0.2 <= timeout <= 5.0:
            raise ValueError('Timeout must be between 0.2 and 5 seconds.')
        self.timeout = timeout
        self.socket = None
        self.broken = False
        self.exchanges: list[dict] = []

    def __enter__(self):
        try:
            self.socket = socket.create_connection((self.target, 44818), timeout=self.timeout)
        except TimeoutError as exc:
            raise TimeoutError(
                f'TCP connection to {self.target}:44818 timed out before any test request was sent. '
                'For a direct connection, check the cable, adapter IPv4 address/subnet, device IP and power. '
                'Firewall filtering is also possible.'
            ) from exc
        return self

    def __exit__(self, *_args):
        if self.socket is not None:
            self.socket.close()
            self.socket = None

    def _receive(self, size: int, deadline: float) -> bytes:
        connection = self.socket
        if connection is None:
            raise ProtocolError('Connection is unavailable.')
        result = bytearray()
        while len(result) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Response deadline exceeded.')
            connection.settimeout(remaining)
            chunk = connection.recv(size - len(result))
            if not chunk:
                raise ProtocolError('Connection closed during response.')
            result.extend(chunk)
            self.exchanges[-1]['response_hex'] += chunk.hex()
        return bytes(result)

    def exchange(self, command: int, payload: bytes = b'', session: int = 0,
                 expect_response: bool = True) -> tuple[int, bytes]:
        return self._exchange(command, payload, session, expect_response)

    def exchange_negative(self, case_id: str, session: int = 0) -> tuple[int, bytes]:
        if case_id == 'FUZ-05':
            return self._exchange(0xFFFF, b'', 0, True)
        if case_id == 'FUZ-06':
            return self._exchange(0x0004, b'', 0, True, request_options=1)
        if case_id == 'FUZ-07':
            return self._exchange(0x0004, b'', 0, True, declared_length=1)
        if case_id == 'FUZ-08':
            if not session:
                raise ValueError('A previously registered session is required.')
            request = bytes.fromhex('0e03200124013001')
            payload = struct.pack('<IHHHHHH', 0, 0, 2, 0, 0, 0x00B2, len(request)) + request
            return self._exchange(0x006F, payload, session, True)
        raise ValueError('Unknown encapsulation or session-negative case.')

    def _exchange(self, command: int, payload: bytes, session: int, expect_response: bool,
                  *, request_options: int = 0, declared_length: int | None = None) -> tuple[int, bytes]:
        if self.socket is None or self.broken:
            raise ProtocolError('Connection is unavailable.')
        if len(payload) > MAX_PAYLOAD:
            raise ValueError('Request exceeds the payload limit.')
        context = bytes(8) if command == LIST_IDENTITY else secrets.token_bytes(8)
        length = len(payload) if declared_length is None else declared_length
        request = HEADER.pack(command, length, session, 0, context, request_options) + payload
        started = time.monotonic()
        deadline = started + self.timeout
        record = {
            'timestamp_utc': datetime.now(timezone.utc).isoformat(),
            'transport': 'TCP',
            'command': f'0x{command:04X}', 'request_hex': request.hex(),
            'response_hex': '', 'error': None,
        }
        self.exchanges.append(record)
        response = b''
        try:
            self.socket.settimeout(self.timeout)
            self.socket.sendall(request)
            if not expect_response:
                record['response_expected'] = False
                return session, b''
            response = self._receive(HEADER.size, deadline)
            reply_command, size, reply_session, status, reply_context, options = HEADER.unpack(response)
            if size > MAX_PAYLOAD:
                raise ProtocolError('Response exceeds the payload limit.')
            response += self._receive(size, deadline)
            if reply_command != command or reply_context != context or options:
                raise ProtocolError('Encapsulation command, context or options mismatch.')
            if status:
                raise EncapsulationStatus(status)
            if command != 0x0065 and reply_session != session:
                raise ProtocolError('Encapsulation session handle mismatch.')
            return reply_session, response[HEADER.size:]
        except EncapsulationStatus as exc:
            record['error'] = str(exc)
            raise
        except TimeoutError as exc:
            self.broken = True
            message = f'Command 0x{command:04X} timed out waiting for its response: {exc}'
            record['error'] = message
            raise TimeoutError(message) from exc
        except (OSError, ValueError) as exc:
            self.broken = True
            record['error'] = str(exc)
            raise
        finally:
            record['elapsed_ms'] = round((time.monotonic() - started) * 1000, 3)
