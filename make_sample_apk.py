#!/usr/bin/env python3
"""Generate sample.apk -- a deliberately vulnerable toy APK (a ZIP).

Contains a plain-text AndroidManifest.xml with an exported activity that
has no permission guard, dangerous permissions, cleartext traffic enabled,
plus a smali-like text file holding a fake hardcoded API key and a
cleartext HTTP URL. All values are fake and exist only for local testing.

Author: Priyanshu Kumar Thakur
License: MIT
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.vulnerable"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-permission android:name="android.permission.READ_SMS"/>
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
    <application
        android:label="VulnerableSample"
        android:usesCleartextTraffic="true"
        android:allowBackup="true">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity
            android:name=".AdminActivity"
            android:exported="true"/>
        <service
            android:name=".SyncService"
            android:exported="true"
            android:permission="com.example.vulnerable.permission.SYNC"/>
        <receiver
            android:name=".BootReceiver"
            android:exported="false"/>
        <provider
            android:name=".DataProvider"
            android:authorities="com.example.vulnerable.provider"
            android:exported="true"/>
    </application>
</manifest>
"""

# Smali-like text. The key below is FAKE (invented for this sample).
SMALI = """.class public Lcom/example/vulnerable/Config;
.super Ljava/lang/Object;

.field public static final API_KEY:Ljava/lang/String; = "sk_test_FAKE1234567890abcdef"
.field public static final BASE_URL:Ljava/lang/String; = "http://api.example-vulnerable.test/v1/login"
.field public static final FIREBASE:Ljava/lang/String; = "https://example-vulnerable.firebaseio.com"

.method public static getKey()Ljava/lang/String;
    .locals 1
    const-string v0, "FAKEHARDCODEDKEY123456789"
    return-object v0
.end method
"""

STRINGS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">VulnerableSample</string>
</resources>
"""


def make_sample_apk(out_path: str | Path = "sample.apk") -> Path:
    out = Path(out_path)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as apk:
        apk.writestr("AndroidManifest.xml", MANIFEST)
        apk.writestr("classes.dex.txt", SMALI)  # smali-like text, not real dex
        apk.writestr("res/values/strings.xml", STRINGS_XML)
        apk.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    return out


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    out = argv[0] if argv else str(Path(__file__).with_name("sample.apk"))
    path = make_sample_apk(out)
    print(f"wrote {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
