"""Loopback-only EtherNet/IP device used to exercise the runners over real TCP."""

import socket
import struct
import threading

from modules.discovery import HEADER
from test_discovery import identity_payload

ATTRIBUTES = {1: b'\x01\x00', 2: b'\x0e\x00', 3: b'\x7b\x00', 4: b'\x02\x07',
              5: b'\x00\x00', 6: bytes.fromhex('78563412'), 7: b'\x07Lab PLC'}


class SimulatedDevice:
    """Closes on UnregisterSession, discards nonzero options and rejects unregistered handles.

    FUZ-01 faults: 'crash' (stop listening), 'drop' (close the stream) or 'silent' (no answer).
    Other faults: 'crash_options' (stop listening on nonzero options), 'bad_length' (CIP-03 value
    too long), 'services_status' (ListServices rejected) or 'no_session' (session table full)."""

    def __init__(self, address: str, fault: str | None = None) -> None:
        self.fault = fault
        self.commands: list[int] = []
        self.sessions: set[int] = set()
        self.connections = 0
        self.listener = socket.socket()
        try:
            self.listener.bind((address, 44818))
            self.listener.listen()
        except OSError:
            self.listener.close()
            raise
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self) -> None:
        self.listener.close()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    @staticmethod
    def _receive(client: socket.socket, size: int) -> bytes:
        data = b''
        while len(data) < size:
            chunk = client.recv(size - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def _serve(self, client: socket.socket) -> None:
        with client:
            try:
                while True:
                    command, size, session, _, context, options = HEADER.unpack(self._receive(client, HEADER.size))
                    self.commands.append(command)
                    payload = self._receive(client, size)
                    status = 0
                    if options:
                        if self.fault == 'crash_options':
                            self.close()
                            return
                        continue
                    if command == 0x0066:
                        self.sessions.discard(session)
                        return
                    if command == 0x0063:
                        payload = identity_payload()
                    elif command == 0x0065:
                        if self.fault == 'no_session':
                            status = 2
                        else:
                            session = 0x1000 + len(self.commands)
                            self.sessions.add(session)
                    elif command == 0x0004:
                        status = 3 if self.fault == 'services_status' else 0
                        payload = b'' if status else b'\x00\x00'
                    elif command == 0x0064:
                        payload = b'\x00\x00'
                    elif command == 0x006F and session not in self.sessions:
                        status, payload = 0x64, b''
                    elif command == 0x006F:
                        request = payload[16:]
                        if request[2:4] == b'\x21\x00':
                            if self.fault == 'crash':
                                self.close()
                            if self.fault in ('crash', 'drop'):
                                return
                            if self.fault == 'silent':
                                continue
                        if request[:6] == bytes.fromhex('0e0320012401'):
                            cip = b'\x8e\x00\x00\x00' + ATTRIBUTES[request[7]]
                            if self.fault == 'bad_length' and request[7] == 3:
                                cip += b'\x00'
                        else:
                            cip = b'\x8e\x00\x05\x00'
                        payload = struct.pack('<IHHHHHH', 0, 0, 2, 0, 0, 0xB2, len(cip)) + cip
                    else:
                        status, payload = 1, b''
                    client.sendall(HEADER.pack(command, len(payload), session, status, context, 0) + payload)
            except OSError:
                return
