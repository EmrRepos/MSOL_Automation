"""Read full USB descriptors on Windows without unbinding the native driver.

Windows will not let libusb/pyusb issue control transfers to a device that is
bound to a native class driver (for example ``usbser`` providing a CDC-ACM COM
port). That is why interface, endpoint and string descriptors come back as
``NotImplementedError`` for devices such as the Micro Motion 5700.

The USB hub driver, however, keeps a cached copy of every descriptor and will
return it through documented IOCTLs -- this is exactly how Microsoft's own
USBView / UsbTreeView tools show the complete descriptor tree while the device
stays bound to its driver and the COM port stays open.

This module enumerates the USB hubs, walks their ports, matches a device by
VID/PID and returns the parsed device/configuration/interface/endpoint/string
descriptors in the same shape ``hardware_helpers.read_descriptors`` produces,
so the Standard USB Validation checks can issue real PASS/FAIL results instead
of BLOCKED.

Everything here is read-only: it only issues USB *GET_DESCRIPTOR* requests
against the hub's cached data. It never writes to the device and never opens the
COM port.
"""

from __future__ import annotations

import struct
import sys


# ---------------------------------------------------------------------------
# Pure descriptor parsing (no OS calls -- unit testable)
# ---------------------------------------------------------------------------

# Standard USB descriptor types
_DT_CONFIG = 0x02
_DT_STRING = 0x03
_DT_INTERFACE = 0x04
_DT_ENDPOINT = 0x05
_DT_CS_INTERFACE = 0x24  # class-specific interface (e.g. CDC functional)

# CDC functional descriptor subtypes, for human-readable reporting
_CDC_SUBTYPES = {
    0x00: "Header",
    0x01: "Call Management",
    0x02: "Abstract Control Management",
    0x06: "Union",
}
_CALL_CAPABILITIES = ((0x01, "call management"), (0x02, "use data interface"))
_ACM_CAPABILITIES = (
    (0x01, "comm features"), (0x02, "line coding and serial state"),
    (0x04, "sends break"), (0x08, "network connection notifications"),
)


def parse_class_specific(chunk, interface_class):
    """Parse one class-specific interface descriptor.

    Subtype numbers are reused by other classes (video, audio), so CDC meaning
    is applied only inside a CDC Communications interface. The raw bytes are
    always kept.
    """
    subtype = chunk[2]
    entry = {
        "bDescriptorSubtype": subtype,
        "name": f"Subtype 0x{subtype:02X}",
        "raw": chunk.hex(" ").upper(),
    }
    if interface_class != 0x02 or subtype not in _CDC_SUBTYPES:
        return entry
    entry["name"] = _CDC_SUBTYPES[subtype]
    if len(chunk) < {0x00: 5, 0x01: 5, 0x02: 4, 0x06: 5}[subtype]:
        entry["error"] = "descriptor too short"
    elif subtype == 0x00:
        entry["bcdCDC"] = f"{chunk[4]:X}.{chunk[3]:02X}"
    elif subtype == 0x06:
        entry["bMasterInterface"] = chunk[3]
        entry["bSlaveInterfaces"] = list(chunk[4:])
    else:
        flags = _CALL_CAPABILITIES if subtype == 0x01 else _ACM_CAPABILITIES
        entry["bmCapabilities"] = chunk[3]
        entry["capabilities"] = [text for bit, text in flags if chunk[3] & bit]
        if subtype == 0x01:
            entry["bDataInterface"] = chunk[4]
    return entry


def parse_device_descriptor(blob):
    """Parse an 18-byte USB device descriptor into a dict."""
    if len(blob) < 18:
        return None
    (bLength, bDescriptorType, bcdUSB, bDeviceClass, bDeviceSubClass,
     bDeviceProtocol, bMaxPacketSize0, idVendor, idProduct, bcdDevice,
     iManufacturer, iProduct, iSerialNumber, bNumConfigurations) = struct.unpack(
        "<BBHBBBBHHHBBBB", bytes(blob[:18]))
    return {
        "bLength": bLength,
        "bDescriptorType": bDescriptorType,
        "bcdUSB": bcdUSB,
        "bDeviceClass": bDeviceClass,
        "bDeviceSubClass": bDeviceSubClass,
        "bDeviceProtocol": bDeviceProtocol,
        "bMaxPacketSize0": bMaxPacketSize0,
        "idVendor": idVendor,
        "idProduct": idProduct,
        "bcdDevice": bcdDevice,
        "iManufacturer": iManufacturer,
        "iProduct": iProduct,
        "iSerialNumber": iSerialNumber,
        "bNumConfigurations": bNumConfigurations,
    }


def parse_configuration(blob):
    """Parse a configuration descriptor blob into config + interface tree.

    Returns ``(config_dict, interfaces_list)`` where each interface carries its
    endpoints and any class-specific (CDC functional) descriptors. The shapes
    match what ``hardware_helpers.read_descriptors`` builds from pyusb so the
    suite's ``descriptor_checks`` / ``endpoint_checks`` can consume it directly.
    """
    data = bytes(blob)
    if len(data) < 9 or data[1] != _DT_CONFIG:
        return None, []

    (bLength, _type, wTotalLength, bNumInterfaces, bConfigurationValue,
     iConfiguration, bmAttributes, bMaxPower) = struct.unpack(
        "<BBHBBBBB", data[:9])
    config = {
        "wTotalLength": wTotalLength,
        "bNumInterfaces": bNumInterfaces,
        "bConfigurationValue": bConfigurationValue,
        "iConfiguration": iConfiguration,
        "bmAttributes": bmAttributes,
        "bMaxPower": bMaxPower,
    }

    interfaces = []
    current = None
    offset = bLength
    total = min(wTotalLength, len(data))
    while offset + 2 <= total:
        length = data[offset]
        if length < 2 or offset + length > total:
            break
        dtype = data[offset + 1]
        chunk = data[offset:offset + length]
        if dtype == _DT_INTERFACE and length >= 9:
            (_l, _t, bInterfaceNumber, bAlternateSetting, bNumEndpoints,
             bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol,
             iInterface) = struct.unpack("<BBBBBBBBB", chunk[:9])
            current = {
                "bInterfaceNumber": bInterfaceNumber,
                "bAlternateSetting": bAlternateSetting,
                "bNumEndpoints": bNumEndpoints,
                "bInterfaceClass": bInterfaceClass,
                "bInterfaceSubClass": bInterfaceSubClass,
                "bInterfaceProtocol": bInterfaceProtocol,
                "iInterface": iInterface,
                "endpoints": [],
                "class_specific": [],
            }
            interfaces.append(current)
        elif dtype == _DT_ENDPOINT and length >= 7 and current is not None:
            (_l, _t, bEndpointAddress, bmAttr, wMaxPacketSize,
             bInterval) = struct.unpack("<BBBBHB", chunk[:7])
            current["endpoints"].append({
                "bEndpointAddress": bEndpointAddress,
                "bmAttributes": bmAttr,
                "wMaxPacketSize": wMaxPacketSize,
                "bInterval": bInterval,
            })
        elif dtype == _DT_CS_INTERFACE and length >= 3 and current is not None:
            current["class_specific"].append(
                parse_class_specific(chunk, current["bInterfaceClass"]))
        offset += length

    return config, interfaces


def parse_string_descriptor(blob):
    """Decode a USB string descriptor (UTF-16LE) into text, or ``None``."""
    data = bytes(blob)
    if len(data) < 2 or data[1] != _DT_STRING:
        return None
    length = data[0]
    payload = data[2:length] if length <= len(data) else data[2:]
    try:
        text = payload.decode("utf-16-le", errors="ignore").rstrip("\x00")
    except Exception:
        return None
    return text or None


# Windows USB_DEVICE_SPEED -> pyusb speed code, so downstream packet-size
# validation (which was written against pyusb speed codes) keeps working.
_WIN_SPEED_TO_PYUSB = {0: 1, 1: 2, 2: 3, 3: 4}


def is_supported():
    """True only on Windows, where these IOCTLs exist."""
    return sys.platform == "win32"


# ---------------------------------------------------------------------------
# Windows IOCTL access (only imported/used on Windows)
# ---------------------------------------------------------------------------

def read_descriptor_tree(vid, pid):
    """Return a parsed descriptor dict for the first VID/PID match, or ``None``.

    ``vid``/``pid`` are hex strings (e.g. ``"15A2"``, ``"0400"``). Any failure
    -- no match, access denied, unexpected layout -- returns ``None`` so the
    caller can fall back cleanly. Never raises.
    """
    if not is_supported():
        return None
    try:
        return _read_tree_windows(int(vid, 16), int(pid, 16))
    except Exception:
        return None


def _read_tree_windows(target_vid, target_pid):
    import ctypes
    from ctypes import wintypes

    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    DIGCF_PRESENT = 0x02
    DIGCF_DEVICEINTERFACE = 0x10
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x01
    FILE_SHARE_WRITE = 0x02
    OPEN_EXISTING = 3

    def ctl_code(function):
        # CTL_CODE(FILE_DEVICE_USB=0x22, function, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
        return (0x22 << 16) | (function << 2)

    IOCTL_USB_GET_NODE_INFORMATION = ctl_code(258)
    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = ctl_code(274)
    IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = ctl_code(260)

    # GUID_DEVINTERFACE_USB_HUB {f18a0e88-c30c-11d0-8815-00a0c906bed8}
    class GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong),
                    ("Data2", ctypes.c_ushort),
                    ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8)]

    hub_guid = GUID(0xf18a0e88, 0xc30c, 0x11d0,
                    (ctypes.c_ubyte * 8)(0x88, 0x15, 0x00, 0xa0, 0xc9, 0x06, 0xbe, 0xd8))

    class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD),
                    ("InterfaceClassGuid", GUID),
                    ("Flags", wintypes.DWORD),
                    ("Reserved", ctypes.POINTER(ctypes.c_ulong))]

    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID),
        wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA),
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]

    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p]
    kernel32.DeviceIoControl.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    def ioctl(handle, code, buf):
        returned = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(
            handle, code, buf, len(buf), buf, len(buf),
            ctypes.byref(returned), None)
        return bool(ok), returned.value

    def hub_paths():
        hdev = setupapi.SetupDiGetClassDevsW(
            ctypes.byref(hub_guid), None, None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
        if not hdev or hdev == INVALID_HANDLE_VALUE:
            return
        try:
            index = 0
            while True:
                ifdata = SP_DEVICE_INTERFACE_DATA()
                ifdata.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
                if not setupapi.SetupDiEnumDeviceInterfaces(
                        hdev, None, ctypes.byref(hub_guid), index,
                        ctypes.byref(ifdata)):
                    break
                index += 1
                needed = wintypes.DWORD(0)
                setupapi.SetupDiGetDeviceInterfaceDetailW(
                    hdev, ctypes.byref(ifdata), None, 0,
                    ctypes.byref(needed), None)
                if needed.value == 0:
                    continue
                detail = ctypes.create_string_buffer(needed.value)
                # cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W: 8 on 64-bit,
                # 6 on 32-bit; the path itself begins at byte offset 4.
                struct.pack_into("<I", detail, 0,
                                 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6)
                if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                        hdev, ctypes.byref(ifdata), detail, needed.value,
                        None, None):
                    continue
                path = ctypes.wstring_at(ctypes.addressof(detail) + 4)
                if path:
                    yield path
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(hdev)

    def open_hub(path):
        handle = kernel32.CreateFileW(
            path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, None,
            OPEN_EXISTING, 0, None)
        if not handle or handle == INVALID_HANDLE_VALUE:
            return None
        return handle

    def port_count(handle):
        buf = ctypes.create_string_buffer(96)
        ok, _ = ioctl(handle, IOCTL_USB_GET_NODE_INFORMATION, buf)
        if not ok:
            return 0
        # NodeType(ULONG,4) + USB_HUB_DESCRIPTOR{bDescLength,bDescType,bNumberOfPorts,...}
        return buf.raw[6]

    def connection_device_descriptor(handle, port):
        # USB_NODE_CONNECTION_INFORMATION_EX: ConnectionIndex(4) +
        # DeviceDescriptor(18) + CurrentConfigurationValue(1) + Speed(1) + ...
        buf = ctypes.create_string_buffer(40)
        struct.pack_into("<I", buf, 0, port)
        ok, _ = ioctl(handle, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, buf)
        if not ok:
            return None, None
        raw = buf.raw
        device = parse_device_descriptor(raw[4:22])
        speed = raw[23]
        return device, speed

    def descriptor_from_connection(handle, port, dtype, index, lang, length):
        # USB_DESCRIPTOR_REQUEST: ConnectionIndex(4) + SETUP_PACKET(8) + Data
        header = 12
        buf = ctypes.create_string_buffer(header + length)
        struct.pack_into("<I", buf, 0, port)
        # bmRequest=0x80, bRequest=GET_DESCRIPTOR(6), wValue=(type<<8)|index
        struct.pack_into("<BBHHH", buf, 4,
                         0x80, 0x06, (dtype << 8) | index, lang, length)
        ok, returned = ioctl(
            handle, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, buf)
        if not ok or returned <= header:
            return b""
        return buf.raw[header:returned]

    for path in hub_paths():
        handle = open_hub(path)
        if handle is None:
            continue
        try:
            for port in range(1, port_count(handle) + 1):
                device, speed = connection_device_descriptor(handle, port)
                if not device:
                    continue
                if device["idVendor"] != target_vid or device["idProduct"] != target_pid:
                    continue

                # Configuration descriptor: read 9-byte header for wTotalLength,
                # then re-read the full blob.
                head = descriptor_from_connection(handle, port, _DT_CONFIG, 0, 0, 9)
                if len(head) < 4:
                    return None
                total = struct.unpack_from("<H", head, 2)[0]
                blob = descriptor_from_connection(
                    handle, port, _DT_CONFIG, 0, 0, total) or head
                config, interfaces = parse_configuration(blob)

                strings = {}
                for label, key in (("manufacturer", "iManufacturer"),
                                   ("product", "iProduct"),
                                   ("serial_number", "iSerialNumber")):
                    idx = device.get(key, 0)
                    if not idx:
                        continue
                    sblob = descriptor_from_connection(
                        handle, port, _DT_STRING, idx, 0x0409, 255)
                    text = parse_string_descriptor(sblob)
                    if text:
                        strings[label] = text

                return {
                    "device": device,
                    "config": config,
                    "interfaces": interfaces,
                    "strings": strings,
                    "speed": _WIN_SPEED_TO_PYUSB.get(speed),
                    "source": "windows_hub_ioctl",
                }
        finally:
            kernel32.CloseHandle(handle)

    return None
