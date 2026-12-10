import ipaddress
import socket
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timezone


HEADER = struct.Struct('<HHII8sI')
LIST_IDENTITY = 0x0063
MAX_PAYLOAD = 16384


class DiscoveryError(ValueError):
    pass


class UDPDiscoveryError(DiscoveryError):
    def __init__(self, message: str, exchange: dict, *, transport_error: bool = False) -> None:
        self.exchange = exchange
        self.transport_error = transport_error
        super().__init__(message)


@dataclass(frozen=True)
class Identity:
    address: str
    port: int
    protocol_version: int
    vendor_id: int
    device_type: int
    product_code: int
    revision: str
    status: int
    serial_number: str
    product_name: str
    state: int


def validate_target(target: str) -> str:
    try:
        address = ipaddress.IPv4Address(target.strip())
    except ipaddress.AddressValueError as exc:
        raise DiscoveryError('Enter one literal IPv4 address, not a hostname or range.') from exc
    if address.is_multicast or address.is_unspecified or int(address) == 0xFFFFFFFF:
        raise DiscoveryError('A unicast IPv4 target is required.')
    return str(address)


def parse_identity_payload(payload: bytes) -> list[Identity]:
    if len(payload) < 2:
        raise DiscoveryError('Missing identity item count.')
    count = struct.unpack_from('<H', payload)[0]
    offset = 2
    identities = []
    for _ in range(count):
        if offset + 4 > len(payload):
            raise DiscoveryError('Truncated identity item header.')
        item_type, size = struct.unpack_from('<HH', payload, offset)
        offset += 4
        if offset + size > len(payload):
            raise DiscoveryError('Truncated identity item.')
        item = payload[offset:offset + size]
        offset += size
        if item_type != 0x000C:
            continue
        if len(item) < 34:
            raise DiscoveryError('Identity item is too short.')
        name_size = item[32]
        if len(item) != 34 + name_size:
            raise DiscoveryError('Invalid product name length.')
        family, port = struct.unpack_from('>HH', item, 2)
        if family != socket.AF_INET:
            raise DiscoveryError('Unsupported identity address family.')
        vendor, device, product = struct.unpack_from('<HHH', item, 18)
        identities.append(Identity(
            address=socket.inet_ntoa(item[6:10]),
            port=port,
            protocol_version=struct.unpack_from('<H', item)[0],
            vendor_id=vendor,
            device_type=device,
            product_code=product,
            revision=f'{item[24]}.{item[25]}',
            status=struct.unpack_from('<H', item, 26)[0],
            serial_number=f'{struct.unpack_from("<I", item, 28)[0]:08X}',
            product_name=item[33:33 + name_size].decode('utf-8', errors='replace'),
            state=item[33 + name_size],
        ))
    if offset != len(payload):
        raise DiscoveryError('Unexpected trailing identity data.')
    return identities


def _receive_exact(connection: socket.socket, size: int, deadline: float) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Identity response deadline exceeded.')
        connection.settimeout(remaining)
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise DiscoveryError('Connection closed before the response was complete.')
        chunks.extend(chunk)
    return bytes(chunks)


class Discovery:
    def discover_udp(self, target: str, timeout: float = 3.0) -> tuple[list[Identity], dict]:
        address = validate_target(target)
        if not 0.2 <= timeout <= 5.0:
            raise DiscoveryError('Timeout must be between 0.2 and 5 seconds.')
        context = bytes(8)
        request = HEADER.pack(LIST_IDENTITY, 0, 0, 0, context, 0)
        started = time.monotonic()
        exchange = {
            'timestamp_utc': datetime.now(timezone.utc).isoformat(),
            'transport': 'UDP',
            'destination': f'{address}:44818',
            'command': f'0x{LIST_IDENTITY:04X}',
            'request_hex': request.hex(),
            'response_hex': '',
            'response_source': None,
            'error': None,
        }
        connection = None
        try:
            connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            connection.settimeout(timeout)
            connection.sendto(request, (address, 44818))
            response, source = connection.recvfrom(HEADER.size + MAX_PAYLOAD + 1)
            exchange['response_hex'] = response.hex()
            exchange['response_source'] = f'{source[0]}:{source[1]}'
            if source[0] != address or source[1] != 44818:
                raise DiscoveryError('UDP response source does not match the requested target and port.')
            if len(response) < HEADER.size:
                raise DiscoveryError('UDP ListIdentity response is shorter than the encapsulation header.')
            command, size, session, status, echoed_context, options = HEADER.unpack_from(response)
            if size > MAX_PAYLOAD:
                raise DiscoveryError('UDP identity response exceeds the size limit.')
            if len(response) != HEADER.size + size:
                raise DiscoveryError('UDP response length does not match its encapsulation header.')
            if command != LIST_IDENTITY or echoed_context != context:
                raise DiscoveryError('UDP response does not match the ListIdentity request.')
            if status:
                raise DiscoveryError(f'UDP encapsulation error: 0x{status:08X}.')
            if session or options:
                raise DiscoveryError('Unexpected session or options in UDP identity response.')
            identities = parse_identity_payload(response[HEADER.size:])
            if not identities:
                raise DiscoveryError('UDP response contained no valid identity items.')
            return identities, exchange
        except UDPDiscoveryError:
            raise
        except (OSError, DiscoveryError) as exc:
            exchange['error'] = str(exc)
            raise UDPDiscoveryError(
                str(exc), exchange, transport_error=isinstance(exc, OSError)
            ) from exc
        finally:
            if connection is not None:
                connection.close()
            exchange['elapsed_ms'] = round((time.monotonic() - started) * 1000, 3)

    def discover(self, target: str, timeout: float = 3.0) -> list[Identity]:
        address = validate_target(target)
        if not 0.2 <= timeout <= 5.0:
            raise DiscoveryError('Timeout must be between 0.2 and 5 seconds.')
        context = bytes(8)
        request = HEADER.pack(LIST_IDENTITY, 0, 0, 0, context, 0)
        deadline = time.monotonic() + timeout
        with socket.create_connection((address, 44818), timeout=timeout) as connection:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Identity request deadline exceeded.')
            connection.settimeout(remaining)
            connection.sendall(request)
            header = _receive_exact(connection, HEADER.size, deadline)
            command, size, session, status, echoed_context, options = HEADER.unpack(header)
            if command != LIST_IDENTITY or echoed_context != context:
                raise DiscoveryError('Response does not match the identity request.')
            if status:
                raise DiscoveryError(f'Encapsulation error: 0x{status:08X}.')
            if session or options:
                raise DiscoveryError('Unexpected session or options in identity response.')
            if size > MAX_PAYLOAD:
                raise DiscoveryError('Identity response exceeds the size limit.')
            return parse_identity_payload(_receive_exact(connection, size, deadline))
