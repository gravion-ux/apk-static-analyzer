#!/usr/bin/env python3
"""APK static analyzer (offline, standard library only).

An APK is a ZIP archive. This tool inspects it without executing anything:
  * AndroidManifest.xml -- plain-text XML, plus a basic binary AXML
    string-pool parser for compiled manifests
  * exported components (activity / service / receiver / provider) and
    whether they are guarded by a permission
  * dangerous (runtime / signature-level sensitive) permissions
  * hardcoded secrets and URLs across archive entries (values redacted)
  * cleartext-traffic posture (usesCleartextTraffic / networkSecurityConfig)

Usage:
    python3 apk_analyzer.py sample.apk [--json]

Author: Priyanshu Kumar Thakur
License: MIT
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

__author__ = "Priyanshu Kumar Thakur"
__version__ = "1.0.0"

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Permissions Android classifies as dangerous / sensitive. Requesting one is
# not a bug by itself, but each widens the blast radius if the app is abused.
DANGEROUS_PERMISSIONS = frozenset({
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
    "android.permission.USE_SIP", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS", "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT", "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.READ_PHONE_NUMBERS", "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ACCEPT_HANDOVER", "android.permission.ADD_VOICEMAIL",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.UWB_RANGING",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
})

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# --------------------------------------------------------------------------
# Secret / URL scanning
# --------------------------------------------------------------------------

_SECRET_PATTERNS = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private_key_block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|client[_-]?secret|secret|access[_-]?token|"
        r"auth[_-]?token|password|passwd)\b[^=\n]{0,60}?=\s*[\"']([^\"'\s]{8,})[\"']")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)")),
]
_URL_PATTERNS = [
    ("firebase_url", re.compile(
        r"https?://[a-z0-9][a-z0-9\-]*\.(?:firebaseio\.com|firebaseapp\.com|"
        r"firebasedatabase\.app)[^\s\"'<>]*", re.I)),
    ("cleartext_http_url", re.compile(r"http://[^\s\"'<>\)\]]+", re.I)),
]

_SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4",
                    ".ogg", ".wav", ".ttf", ".otf", ".woff", ".woff2", ".so",
                    ".dex", ".arsc"}
_MAX_ENTRY_BYTES = 5 * 1024 * 1024


def redact(value: str) -> str:
    """Redact a secret, keeping only a short fingerprint for triage."""
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}***{value[-2:]} (len={len(value)})"


def scan_text_for_secrets(entry_name: str, text: str) -> list[dict]:
    """Return findings (secrets redacted, URLs shown) for one text blob."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(1) if match.lastindex else match.group(0)
            key = (kind, raw)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "entry": entry_name, "type": kind,
                "value_redacted": redact(raw),
                "line": text.count("\n", 0, match.start()) + 1,
            })
    for kind, pattern in _URL_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0).rstrip(".,;")
            # The Android XML namespace is not a network endpoint.
            if raw.startswith("http://schemas.android.com"):
                continue
            key = (kind, raw)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "entry": entry_name, "type": kind,
                "value_redacted": raw[:200],
                "line": text.count("\n", 0, match.start()) + 1,
            })
    return findings


# --------------------------------------------------------------------------
# Binary AXML string pool
# --------------------------------------------------------------------------

_RES_STRING_POOL_TYPE = 0x0001
_UTF8_FLAG = 0x00000100


def _read_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    """AXML UTF-8 lengths: 1 byte, or 2 if the high bit is set."""
    first = data[pos]
    pos += 1
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[pos], pos + 1
    return first, pos


def _read_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    """AXML UTF-16 lengths: 1 u16, or 2 if the high bit is set."""
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        second = struct.unpack_from("<H", data, pos)[0]
        return ((first & 0x7FFF) << 16) | second, pos + 2
    return first, pos


def _parse_string_pool_chunk(data: bytes, chunk_start: int) -> list[str]:
    """Parse one ResStringPool chunk starting at chunk_start."""
    if chunk_start + 28 > len(data):
        return []
    _type, header_size, chunk_size = struct.unpack_from("<HHI", data, chunk_start)
    if header_size < 28 or chunk_size < header_size:
        return []
    string_count, _style_count, flags, strings_start, _styles_start = \
        struct.unpack_from("<IIIII", data, chunk_start + 8)
    offsets_at = chunk_start + header_size
    strings_at = chunk_start + strings_start
    is_utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    for i in range(string_count):
        off_pos = offsets_at + i * 4
        if off_pos + 4 > len(data):
            break
        (offset,) = struct.unpack_from("<I", data, off_pos)
        pos = strings_at + offset
        try:
            if is_utf8:
                _char_len, pos = _read_utf8_len(data, pos)   # chars (unused)
                byte_len, pos = _read_utf8_len(data, pos)    # bytes
                raw = data[pos:pos + byte_len]
                strings.append(raw.decode("utf-8", "replace"))
            else:
                char_len, pos = _read_utf16_len(data, pos)
                raw = data[pos:pos + char_len * 2]
                strings.append(raw.decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            continue
    return strings


def parse_axml_string_pool(data: bytes) -> list[str]:
    """Extract every string from a binary AndroidManifest.xml (AXML).

    Walks the top-level ResChunk sequence and parses each string-pool
    chunk. Returns [] if the data is not recognisable AXML. This recovers
    permission names, component class names and attribute names/values as
    plain strings, which is enough for a first-pass triage even without a
    full AXML attribute decoder.
    """
    if len(data) < 8:
        return []
    _type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if header_size < 8:
        return []
    strings: list[str] = []
    pos = header_size
    end = min(len(data), total_size) if total_size else len(data)
    while pos + 8 <= end:
        chunk_type, chunk_header, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or chunk_header < 8:
            break
        if chunk_type == _RES_STRING_POOL_TYPE:
            strings.extend(_parse_string_pool_chunk(data, pos))
        pos += chunk_size
    return strings


def _is_binary_axml(data: bytes) -> bool:
    return len(data) >= 4 and data[:2] == b"\x03\x00" and not data.lstrip().startswith(b"<")


# --------------------------------------------------------------------------
# Manifest parsing
# --------------------------------------------------------------------------

def _attr(elem: ET.Element, name: str) -> str | None:
    for key in (f"{{{ANDROID_NS}}}{name}", f"android:{name}", name):
        if key in elem.attrib:
            return elem.attrib[key]
    return None


def _truthy(value: str | None) -> bool:
    return value is not None and value.strip().lower() in ("true", "1")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_manifest_xml(data: bytes) -> dict:
    """Parse a plain-text AndroidManifest.xml into a normalised dict."""
    root = ET.fromstring(data)  # raises ET.ParseError on bad XML
    permissions: list[str] = []
    for elem in root.iter():
        if _local(elem.tag) in ("uses-permission", "uses-permission-sdk-23"):
            name = _attr(elem, "name")
            if name and name not in permissions:
                permissions.append(name)

    app = next((e for e in root if _local(e.tag) == "application"), None)
    components: list[dict] = []
    cleartext = None
    network_config = None
    debuggable = None
    allow_backup = None
    if app is not None:
        cleartext = _attr(app, "usesCleartextTraffic")
        network_config = _attr(app, "networkSecurityConfig")
        debuggable = _attr(app, "debuggable")
        allow_backup = _attr(app, "allowBackup")
        for elem in app:
            tag = _local(elem.tag)
            if tag not in COMPONENT_TAGS:
                continue
            name = _attr(elem, "name") or _attr(elem, "authorities") or "(unnamed)"
            exported_attr = _attr(elem, "exported")
            has_intent_filter = any(_local(c.tag) == "intent-filter" for c in elem)
            # Pre-Android-12 rule (still the right triage heuristic): an
            # intent-filter implies exported unless exported=false.
            exported = _truthy(exported_attr) or (
                exported_attr is None and has_intent_filter)
            # Providers default to exported on very old targetSdk levels.
            if tag == "provider" and exported_attr is None:
                exported = True
            permission = _attr(elem, "permission") or _attr(elem, "readPermission") \
                or _attr(elem, "writePermission")
            components.append({
                "type": tag, "name": name, "exported": exported,
                "exported_explicit": exported_attr is not None,
                "has_intent_filter": has_intent_filter,
                "permission": permission,
                "exported_without_permission": bool(exported and not permission),
            })

    return {
        "format": "plain_xml",
        "package": root.attrib.get("package"),
        "version_name": _attr(root, "versionName"),
        "version_code": _attr(root, "versionCode"),
        "permissions": permissions,
        "dangerous_permissions": [p for p in permissions
                                  if p in DANGEROUS_PERMISSIONS],
        "components": components,
        "uses_cleartext_traffic": _truthy(cleartext) if cleartext is not None else None,
        "network_security_config": network_config,
        "debuggable": _truthy(debuggable) if debuggable is not None else None,
        "allow_backup": _truthy(allow_backup) if allow_backup is not None else None,
        "strings": [],
    }


_COMPONENT_HINT = re.compile(
    r"^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)+$")


def parse_manifest_binary(data: bytes) -> dict:
    """Best-effort triage of a compiled (binary AXML) manifest.

    Recovers the string pool, then classifies strings into permissions and
    likely component class names. Attribute *values* (exported=true/false,
    usesCleartextTraffic) live in typed attribute records, not the pool,
    so those are reported as unknown rather than guessed.
    """
    strings = parse_axml_string_pool(data)
    permissions = sorted({s for s in strings
                          if s.startswith("android.permission.")})
    components = []
    for s in strings:
        if _COMPONENT_HINT.match(s) and not s.startswith("android.permission.") \
                and not s.startswith("android.intent.") \
                and not s.startswith("android.app.") \
                and (s.endswith(("Activity", "Service", "Receiver", "Provider"))
                     or ".ui." in s):
            components.append({
                "type": "unknown (binary manifest)", "name": s,
                "exported": None, "exported_explicit": False,
                "has_intent_filter": None, "permission": None,
                "exported_without_permission": False,
            })
    package = next((s for s in strings
                    if _COMPONENT_HINT.match(s)
                    and not s.startswith("android.")), None)
    return {
        "format": "binary_axml",
        "package": package,
        "version_name": None, "version_code": None,
        "permissions": permissions,
        "dangerous_permissions": [p for p in permissions
                                  if p in DANGEROUS_PERMISSIONS],
        "components": components,
        "uses_cleartext_traffic": None,
        "network_security_config": ("present (string in pool)"
                                    if "networkSecurityConfig" in strings
                                    else None),
        "debuggable": None, "allow_backup": None,
        "strings": strings,
    }


def parse_manifest(data: bytes) -> dict:
    """Dispatch on plain XML vs binary AXML."""
    if _is_binary_axml(data):
        return parse_manifest_binary(data)
    return parse_manifest_xml(data)


# --------------------------------------------------------------------------
# Whole-APK analysis
# --------------------------------------------------------------------------

def analyze_apk(path: str | Path) -> dict:
    """Analyze an APK (ZIP) file and return a JSON-serialisable report."""
    path = Path(path)
    report: dict = {
        "file": str(path), "entries": [], "manifest": None,
        "secret_findings": [], "risk_flags": [], "errors": [],
    }
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        report["errors"].append(f"not a readable APK/ZIP: {exc}")
        return report

    with archive:
        infos = archive.infolist()
        report["entries"] = [i.filename for i in infos]

        manifest_data = None
        for info in infos:
            name = info.filename
            if name == "AndroidManifest.xml":
                manifest_data = archive.read(info)
            if info.is_dir() or info.file_size > _MAX_ENTRY_BYTES:
                continue
            if Path(name).suffix.lower() in _SKIP_EXTENSIONS:
                continue
            try:
                raw = archive.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                report["errors"].append(f"cannot read {name}: {exc}")
                continue
            text = raw.decode("utf-8", "ignore")
            report["secret_findings"].extend(
                scan_text_for_secrets(name, text))

        if manifest_data is None:
            report["errors"].append("AndroidManifest.xml not found in archive")
        else:
            try:
                report["manifest"] = parse_manifest(manifest_data)
            except ET.ParseError as exc:
                # Maybe it is binary AXML our sniff missed; try the pool.
                fallback = parse_manifest_binary(manifest_data)
                if fallback["strings"]:
                    report["manifest"] = fallback
                else:
                    report["errors"].append(f"manifest parse failed: {exc}")

    manifest = report["manifest"] or {}
    flags = report["risk_flags"]
    for comp in manifest.get("components", []):
        if comp.get("exported_without_permission"):
            flags.append(f"exported {comp['type']} without permission: "
                         f"{comp['name']}")
    for perm in manifest.get("dangerous_permissions", []):
        flags.append(f"dangerous permission: {perm}")
    if manifest.get("uses_cleartext_traffic") is True:
        flags.append("usesCleartextTraffic=true (cleartext HTTP allowed app-wide)")
    if manifest.get("uses_cleartext_traffic") is None \
            and not manifest.get("network_security_config") \
            and manifest.get("format") == "plain_xml":
        flags.append("no networkSecurityConfig declared (platform defaults apply)")
    if manifest.get("debuggable") is True:
        flags.append("android:debuggable=true")
    if manifest.get("allow_backup") is True:
        flags.append("android:allowBackup=true")
    for finding in report["secret_findings"]:
        flags.append(f"{finding['type']} in {finding['entry']}:"
                     f"{finding['line']} -> {finding['value_redacted']}")
    return report


def format_report(report: dict) -> str:
    lines = [f"APK: {report['file']}",
             f"Entries: {len(report['entries'])}"]
    manifest = report.get("manifest")
    if manifest:
        lines += [
            f"Manifest format: {manifest['format']}",
            f"Package: {manifest.get('package')}",
            f"Version: {manifest.get('version_name')} "
            f"(code {manifest.get('version_code')})",
            "",
            f"Permissions ({len(manifest['permissions'])}):",
        ]
        for perm in manifest["permissions"]:
            mark = "  [DANGEROUS]" if perm in DANGEROUS_PERMISSIONS else ""
            lines.append(f"  - {perm}{mark}")
        lines += ["", f"Components ({len(manifest['components'])}):"]
        for comp in manifest["components"]:
            exported = comp["exported"]
            state = "exported" if exported else (
                "exported=unknown" if exported is None else "not exported")
            guard = f", permission={comp['permission']}" if comp["permission"] \
                else ", no permission"
            warn = "  <-- EXPORTED WITHOUT PERMISSION" \
                if comp["exported_without_permission"] else ""
            lines.append(f"  - [{comp['type']}] {comp['name']} "
                         f"({state}{guard}){warn}")
        lines += [
            "",
            f"usesCleartextTraffic: {manifest.get('uses_cleartext_traffic')}",
            f"networkSecurityConfig: {manifest.get('network_security_config')}",
            f"debuggable: {manifest.get('debuggable')}  "
            f"allowBackup: {manifest.get('allow_backup')}",
        ]
        if manifest.get("strings"):
            lines.append(f"AXML string pool: {len(manifest['strings'])} strings")
    lines += ["", f"Secret / URL findings ({len(report['secret_findings'])}):"]
    for f in report["secret_findings"]:
        lines.append(f"  - {f['type']} in {f['entry']}:{f['line']} "
                     f"-> {f['value_redacted']}")
    lines += ["", f"Risk flags ({len(report['risk_flags'])}):"]
    for flag in report["risk_flags"]:
        lines.append(f"  ! {flag}")
    for err in report["errors"]:
        lines.append(f"ERROR: {err}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline APK static analyzer (stdlib only). "
                    f"Author: {__author__}")
    parser.add_argument("apk", help="path to the .apk file")
    parser.add_argument("--json", action="store_true",
                        help="emit the report as JSON")
    args = parser.parse_args(argv)
    report = analyze_apk(args.apk)
    if args.json:
        # The raw AXML string pool can be huge; keep JSON output triage-sized.
        printable = json.loads(json.dumps(report))
        if printable.get("manifest"):
            printable["manifest"].pop("strings", None)
        print(json.dumps(printable, indent=2))
    else:
        print(format_report(report))
    return 1 if report["errors"] and not report["manifest"] else 0


if __name__ == "__main__":
    sys.exit(main())
