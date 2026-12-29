"""
Device profile loading and matching.

A device profile is a JSON file that describes how to talk to a specific
device: the serial port settings plus an ordered list of command/response
exchanges. This keeps device-specific protocol knowledge out of the test
plugins so the same plugin works for any device.

Profiles match devices by VID/PID (wildcards allowed); a profile marked
`"default": true` is used when nothing else matches. Packaged applications
also load generated profiles from persistent local application data.
"""

import json
import os
import re
import sys

PROFILE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "device_profiles"
)


def writable_profile_dir():
    if getattr(sys, "frozen", False):
        return os.path.join(os.environ["LOCALAPPDATA"], "USB_Pentest_Framework", "device_profiles")
    return PROFILE_DIR


DEFAULT_SERIAL = {
    "baudrate": 115200,
    "timeout": 2,
    "read_size": 256,
    "settle": 0.2,
    "bytesize": 8,
    "parity": "N",
    "stopbits": 1
}

DEFAULT_COMMAND = {
    "name": "Unnamed Command",
    "payload": "",
    "protocol": None,
    "expect": None,
    "append_crc": False,
    "append_newline": False,
    "verify_crc": False,
    "required": True
}


def _normalise_id(value):
    """Normalise a VID/PID to bare uppercase hex for comparison."""
    if value is None:
        return ""
    text = str(value).strip().upper()
    if text.startswith("0X"):
        text = text[2:]
    return text.lstrip("0") or "0"


def _matches(pattern, value):
    if pattern is None or pattern == "*":
        return True
    return _normalise_id(pattern) == _normalise_id(value)


def load_profiles(directory=None, logger=None):
    """Load every valid profile from the profile directory."""
    directories = [directory] if directory is not None else [PROFILE_DIR]
    writable = writable_profile_dir() if directory is None else None
    if writable and os.path.normcase(os.path.abspath(writable)) != os.path.normcase(os.path.abspath(PROFILE_DIR)):
        directories.append(writable)
    profiles = []

    for folder in directories:
        if not os.path.isdir(folder):
            continue
        for filename in sorted(os.listdir(folder)):
            if not filename.lower().endswith(".json"):
                continue
            path = os.path.join(folder, filename)
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                data["_source"] = filename
                profiles.append(data)
            except (OSError, ValueError, TypeError) as ex:
                if logger:
                    logger(f"[WARN] Invalid device profile {path}: {ex}")

    return profiles


def create_discovered_profile(device, logger=None):
    """Create a command-free profile for a new USB VID/PID pair."""
    if not device.get("usb_backed"):
        return None
    vid = str(device.get("vid") or "").upper().removeprefix("0X")
    pid = str(device.get("pid") or "").upper().removeprefix("0X")
    if not re.fullmatch(r"[0-9A-F]{4}", vid) or not re.fullmatch(r"[0-9A-F]{4}", pid):
        raise ValueError("USB VID and PID must both be available as four hexadecimal digits")

    for profile in load_profiles(logger=logger):
        match = profile.get("match") or {}
        if (match.get("vid") not in (None, "*") and match.get("pid") not in (None, "*")
                and _matches(match["vid"], vid) and _matches(match["pid"], pid)):
            return None

    folder = writable_profile_dir()
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"auto_{vid}_{pid}.json")
    data = {
        "name": f"Discovered USB device {vid}:{pid}",
        "auto_discovered": True,
        "description": (
            "Automatically discovered VID/PID; device identity and serial settings are unverified. "
            "No commands are configured."
        ),
        "match": {"vid": vid, "pid": pid},
        "discovery": {
            "name": str(device.get("name") or "Unknown"),
            "manufacturer": str(device.get("manufacturer") or "Unknown"),
        },
        "commands": [],
    }
    try:
        with open(path, "x", encoding="utf-8") as handle:
            try:
                json.dump(data, handle, indent=2, ensure_ascii=True)
                handle.write("\n")
            except (OSError, TypeError, ValueError):
                handle.close()
                os.remove(path)
                raise
    except FileExistsError as error:
        raise FileExistsError(f"Cannot create profile; existing file was not overwritten: {path}") from error
    return path


def find_profile(device, directory=None, logger=None):
    """
    Return the best matching profile for a device, or None.

    Explicit matching profiles take priority over discovered profiles.
    Within each group, specific VID/PID matches win over wildcard matches.
    """
    profiles = load_profiles(directory, logger)
    if not profiles:
        return None

    vid = device.get("vid")
    pid = device.get("pid")

    best = None
    best_score = -1

    for profile in profiles:
        match = profile.get("match") or {}
        vid_pattern = match.get("vid")
        pid_pattern = match.get("pid")

        if profile.get("default") and best_score < 0:
            best = profile
            best_score = 0

        if not match:
            continue

        if not (_matches(vid_pattern, vid) and _matches(pid_pattern, pid)):
            continue

        score = 1
        if vid_pattern not in (None, "*"):
            score += 1
        if pid_pattern not in (None, "*"):
            score += 1
        if not profile.get("auto_discovered"):
            score += 3

        if score > best_score:
            best = profile
            best_score = score

    return best


GENERIC_MODBUS_PROFILE = "generic_modbus_rtu.json"


def _load_named_profile(filename, logger=None):
    """Load a single named profile from the writable dir first, then the shipped dir."""
    seen = set()
    for folder in (writable_profile_dir(), PROFILE_DIR):
        key = os.path.normcase(os.path.abspath(folder))
        if key in seen:
            continue
        seen.add(key)
        path = os.path.join(folder, filename)
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    return json.load(handle)
            except (OSError, ValueError, TypeError) as ex:
                if logger:
                    logger(f"[WARN] Invalid profile {path}: {ex}")
    return None


def fallback_commands(logger=None):
    """Read-only probes used when a device has no profile commands of its own."""
    return commands(_load_named_profile(GENERIC_MODBUS_PROFILE, logger))


def resolve_commands(profile, logger=None, allow_fallback=False):
    """Return the profile's own commands, or the generic read-only fallback probes.

    The fallback is used only when ``allow_fallback`` is true, so by default
    nothing is sent to a device that has no profile of its own. The fallback
    contains only read-only commands, so it never introduces a state-changing
    write: writing to a device still requires a device-specific profile and the
    active-write opt-in.
    """
    own = commands(profile)
    if own:
        return own
    if not allow_fallback:
        return []
    fallback = fallback_commands(logger)
    if fallback and logger:
        logger(
            "[INFO] No device-specific commands defined; using generic Modbus RTU "
            "read-only fallback probes (safe, read-only; opt-in enabled)."
        )
    return fallback


def serial_settings(profile):
    """Merge a profile's serial settings over the defaults."""
    settings = dict(DEFAULT_SERIAL)
    if profile:
        settings.update(profile.get("serial") or {})
    return settings


def line_settings(settings):
    """Return the character framing arguments for opening a serial port."""
    return {key: settings.get(key, DEFAULT_SERIAL[key]) for key in ("bytesize", "parity", "stopbits")}


def commands(profile):
    """Return the profile's commands with defaults applied."""
    if not profile:
        return []

    result = []
    for entry in profile.get("commands") or []:
        command = dict(DEFAULT_COMMAND)
        command.update(entry)
        result.append(command)
    return result
