#!/usr/bin/env python3
"""Tests for apk_analyzer.py. Author: Priyanshu Kumar Thakur (MIT)."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import apk_analyzer as aa
from make_sample_apk import MANIFEST, make_sample_apk


def build_axml(strings, utf8=True):
    """Build a minimal binary AXML file holding one string-pool chunk."""
    encoded, offsets = b"", []
    for s in strings:
        offsets.append(len(encoded))
        if utf8:
            raw = s.encode("utf-8")
            encoded += bytes([len(s), len(raw)]) + raw + b"\x00"
        else:
            encoded += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    chunk_size = strings_start + len(encoded)
    if chunk_size % 4:  # chunks are 4-byte aligned
        pad = 4 - chunk_size % 4
        encoded += b"\x00" * pad
        chunk_size += pad
    pool = struct.pack("<HHIIIIII", 0x0001, header_size, chunk_size,
                       len(strings), 0, 0x100 if utf8 else 0,
                       strings_start, 0)
    pool += b"".join(struct.pack("<I", o) for o in offsets) + encoded
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool)) + pool


class TestPlainManifest(unittest.TestCase):
    def test_exported_dangerous_and_cleartext(self):
        m = aa.parse_manifest_xml(MANIFEST.encode())
        self.assertEqual(m["package"], "com.example.vulnerable")
        self.assertTrue(m["uses_cleartext_traffic"])
        self.assertIn("android.permission.CAMERA", m["dangerous_permissions"])
        self.assertIn("android.permission.READ_SMS", m["dangerous_permissions"])
        self.assertNotIn("android.permission.INTERNET",
                         m["dangerous_permissions"])
        by_name = {c["name"]: c for c in m["components"]}
        self.assertTrue(by_name[".AdminActivity"]["exported_without_permission"])
        self.assertTrue(by_name[".DataProvider"]["exported_without_permission"])
        # Exported but permission-guarded: not flagged.
        self.assertTrue(by_name[".SyncService"]["exported"])
        self.assertFalse(by_name[".SyncService"]["exported_without_permission"])
        self.assertFalse(by_name[".BootReceiver"]["exported"])

    def test_intent_filter_implies_exported(self):
        xml = b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.x"><application>
            <activity android:name=".A">
              <intent-filter><action android:name="android.intent.action.VIEW"/>
              </intent-filter></activity>
            <activity android:name=".B" android:exported="false">
              <intent-filter><action android:name="android.intent.action.VIEW"/>
              </intent-filter></activity>
            <provider android:name=".P" android:authorities="com.example.x.p"/>
            </application></manifest>"""
        by_name = {c["name"]: c for c in aa.parse_manifest_xml(xml)["components"]}
        self.assertTrue(by_name[".A"]["exported"])
        self.assertFalse(by_name[".B"]["exported"])
        self.assertTrue(by_name[".P"]["exported"])  # provider default


class TestSecretScan(unittest.TestCase):
    def test_patterns_and_redaction(self):
        text = (
            'api_key = "FAKEHARDCODEDKEY123456789"\n'
            "aws = AKIAIOSFODNN7EXAMPLE\n"
            "url = http://api.example.test/v1\n"
            "db = https://demo-app.firebaseio.com\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            'xmlns:android="http://schemas.android.com/apk/res/android"\n'
        )
        findings = aa.scan_text_for_secrets("x.txt", text)
        types = {f["type"] for f in findings}
        self.assertEqual(types, {"generic_secret_assignment",
                                 "aws_access_key_id", "cleartext_http_url",
                                 "firebase_url", "private_key_block"})
        blob = json.dumps(findings)
        self.assertNotIn("FAKEHARDCODEDKEY123456789", blob)  # redacted
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
        self.assertNotIn("schemas.android.com", blob)  # namespace ignored

    def test_redact(self):
        self.assertEqual(aa.redact("short"), "sh***")
        self.assertTrue(aa.redact("abcdefghijkl").startswith("abcd***kl"))


class TestBinaryAxml(unittest.TestCase):
    STRINGS = ["com.example.vulnerable", "android.permission.CAMERA",
               "android.permission.INTERNET",
               "com.example.vulnerable.MainActivity", "exported"]

    def test_utf8_string_pool(self):
        self.assertEqual(aa.parse_axml_string_pool(build_axml(self.STRINGS)),
                         self.STRINGS)

    def test_utf16_string_pool_and_binary_manifest(self):
        data = build_axml(self.STRINGS, utf8=False)
        self.assertEqual(aa.parse_axml_string_pool(data), self.STRINGS)
        m = aa.parse_manifest(data)
        self.assertEqual(m["format"], "binary_axml")
        self.assertEqual(m["dangerous_permissions"],
                         ["android.permission.CAMERA"])
        self.assertEqual([c["name"] for c in m["components"]],
                         ["com.example.vulnerable.MainActivity"])
        # Attribute values are not guessed from the pool.
        self.assertIsNone(m["uses_cleartext_traffic"])

    def test_garbage_is_not_axml(self):
        self.assertEqual(aa.parse_axml_string_pool(b"not axml at all"), [])


class TestAnalyzeApk(unittest.TestCase):
    def test_sample_apk_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_sample_apk(Path(tmp) / "sample.apk")
            report = aa.analyze_apk(apk)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["manifest"]["package"],
                         "com.example.vulnerable")
        types = {f["type"] for f in report["secret_findings"]}
        self.assertIn("generic_secret_assignment", types)
        self.assertIn("cleartext_http_url", types)
        self.assertIn("firebase_url", types)
        flags = "\n".join(report["risk_flags"])
        self.assertIn("exported activity without permission: .AdminActivity",
                      flags)
        self.assertIn("usesCleartextTraffic=true", flags)
        self.assertNotIn("sk_test_FAKE1234567890abcdef", flags)

    def test_missing_manifest_and_bad_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            no_manifest = Path(tmp) / "x.apk"
            with zipfile.ZipFile(no_manifest, "w") as z:
                z.writestr("a.txt", "hello")
            report = aa.analyze_apk(no_manifest)
            self.assertIsNone(report["manifest"])
            self.assertTrue(any("not found" in e for e in report["errors"]))

            bad = Path(tmp) / "bad.apk"
            bad.write_bytes(b"definitely not a zip")
            report = aa.analyze_apk(bad)
            self.assertTrue(report["errors"])

    def test_cli_json(self):
        here = Path(__file__).parent
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_sample_apk(Path(tmp) / "sample.apk")
            out = subprocess.run(
                [sys.executable, str(here / "apk_analyzer.py"),
                 str(apk), "--json"],
                capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        data = json.loads(out.stdout)
        self.assertEqual(data["manifest"]["format"], "plain_xml")
        self.assertTrue(data["risk_flags"])


if __name__ == "__main__":
    unittest.main()
