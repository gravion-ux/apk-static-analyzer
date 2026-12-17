# apk_analyzer — APK Static Analyzer

**Offline Android APK static analysis — exported components, dangerous permissions, hardcoded secrets and cleartext traffic in one pass.**

Offline, standard-library-only Python tool that triages an Android APK
(an APK is just a ZIP archive) without executing anything and without
any network access.

**Author:** Priyanshu Kumar Thakur · **License:** MIT

## Why this exists (attack background)

### Exported component abuse
Activities, services, broadcast receivers and content providers declared
`android:exported="true"` — or carrying an `<intent-filter>`, which
historically implied exported — can be invoked by *any other app* on the
device. If such a component performs privileged actions (opening an
admin screen, starting a sync, answering provider queries) and is not
guarded by an `android:permission`, a malicious app with no permissions
of its own can drive it directly, bypassing the app's own UI and login
flow. Content providers are especially sensitive: an exported provider
can expose the app's database/files to every other app. This tool lists
every component, whether it is exported, and flags
**exported without permission** for manual review. (A launcher activity
is expected to be exported — judge each flag in context.)

### Hardcoded secrets
API keys, cloud access keys, tokens and private keys baked into an APK
are public the moment the APK ships: anyone can unzip it and grep. A
leaked key can mean abused cloud quotas, data access, or impersonation
of the app's backend traffic. This tool regex-scans text entries in the
archive for AWS-style access key IDs, Google-style API keys, generic
`api_key`/`secret`/`token`/`password` assignments, bearer tokens,
private-key blocks, Firebase database URLs and cleartext `http://` URLs.
Secret values are **redacted** in the output (short fingerprint only),
so reports can be shared without re-leaking the secret.

### Cleartext traffic
`android:usesCleartextTraffic="true"` allows plain HTTP app-wide, so
credentials and session data can be read or modified by anyone on the
network path. A `networkSecurityConfig` is the modern way to scope any
cleartext exception to specific domains; its absence means platform
defaults apply. The tool reports both, plus `debuggable` and
`allowBackup` posture.

### Dangerous permissions
Permissions such as `CAMERA`, `READ_SMS`, `RECORD_AUDIO` and
`ACCESS_FINE_LOCATION` widen the blast radius if the app (or one of its
exported components) is abused. The tool marks them `[DANGEROUS]` so
reviewers can ask whether each one is justified.

## What it parses

- **Plain-text `AndroidManifest.xml`** — full parse: package, version,
  permissions, components with exported/permission/intent-filter state,
  cleartext, network security config, debuggable, allowBackup.
- **Binary `AndroidManifest.xml` (AXML)** — real APKs ship a compiled
  manifest. The tool includes a basic AXML string-pool parser (UTF-8 and
  UTF-16 pools) that recovers permission names, likely component class
  names and attribute names from the pool. Typed attribute *values*
  (e.g. `exported=true`) live outside the pool, so for binary manifests
  those are honestly reported as unknown rather than guessed — use the
  pool output as a first-pass triage, then confirm with a full decoder.
- **Every text entry in the ZIP** (size-capped, binary/media entries
  skipped) for the secret/URL patterns above.

## Usage

```bash
python3 make_sample_apk.py            # writes sample.apk (toy vulnerable APK)
python3 apk_analyzer.py sample.apk    # human-readable report
python3 apk_analyzer.py sample.apk --json
python3 -m unittest -v                # run the test suite
```

Requires Python 3.10+. No third-party dependencies, no network.

## Sample output

`sample.apk` contains a plain-text manifest with an exported admin
activity and provider (no permission), dangerous permissions
(`CAMERA`, `READ_SMS`, `ACCESS_FINE_LOCATION`), `usesCleartextTraffic`
enabled, and a smali-like text file holding a fake hardcoded key, a
cleartext HTTP URL and a Firebase URL. All sample values are fake.

```text
$ python3 apk_analyzer.py sample.apk
APK: sample.apk
Entries: 4
Manifest format: plain_xml
Package: com.example.vulnerable
Version: 1.0 (code 1)

Permissions (4):
  - android.permission.INTERNET
  - android.permission.CAMERA  [DANGEROUS]
  - android.permission.READ_SMS  [DANGEROUS]
  - android.permission.ACCESS_FINE_LOCATION  [DANGEROUS]

Components (5):
  - [activity] .MainActivity (exported, no permission)  <-- EXPORTED WITHOUT PERMISSION
  - [activity] .AdminActivity (exported, no permission)  <-- EXPORTED WITHOUT PERMISSION
  - [service] .SyncService (exported, permission=com.example.vulnerable.permission.SYNC)
  - [receiver] .BootReceiver (not exported, no permission)
  - [provider] .DataProvider (exported, no permission)  <-- EXPORTED WITHOUT PERMISSION

usesCleartextTraffic: True
networkSecurityConfig: None
debuggable: None  allowBackup: True

Secret / URL findings (3):
  - generic_secret_assignment in classes.dex.txt:4 -> sk_t***ef (len=28)
  - firebase_url in classes.dex.txt:6 -> https://example-vulnerable.firebaseio.com
  - cleartext_http_url in classes.dex.txt:5 -> http://api.example-vulnerable.test/v1/login

Risk flags (11):
  ! exported activity without permission: .MainActivity
  ! exported activity without permission: .AdminActivity
  ! exported provider without permission: .DataProvider
  ! dangerous permission: android.permission.CAMERA
  ! dangerous permission: android.permission.READ_SMS
  ! dangerous permission: android.permission.ACCESS_FINE_LOCATION
  ! usesCleartextTraffic=true (cleartext HTTP allowed app-wide)
  ! android:allowBackup=true
  ! generic_secret_assignment in classes.dex.txt:4 -> sk_t***ef (len=28)
  ! firebase_url in classes.dex.txt:6 -> https://example-vulnerable.firebaseio.com
  ! cleartext_http_url in classes.dex.txt:5 -> http://api.example-vulnerable.test/v1/login
```

## Limitations

- Static triage only: flags need manual confirmation in code; an
  exported component may still check callers at runtime.
- Binary-manifest support is string-pool level (see above); `.dex`
  bytecode is not decompiled, so secrets that exist only as dex strings
  in a real APK need a decompiler pass.
- Regex secret scanning can miss obfuscated/encoded secrets and can
  false-positive on test fixtures — findings are leads, not proof.

## Files

| File | Purpose |
|---|---|
| `apk_analyzer.py` | The analyzer (CLI + importable API) |
| `make_sample_apk.py` | Generates the toy vulnerable `sample.apk` |
| `sample.apk` | Generated sample (fake values only) |
| `test_apk_analyzer.py` | `unittest` suite (manifest, AXML pools, secrets, CLI) |

Only analyze APKs you own or are authorized to test.

## Who is this for

Mobile pentesters triaging APKs quickly and appsec engineers gating builds on manifest-level risk.

**Keywords:** APK static analysis, Android manifest audit, exported components, dangerous permissions, hardcoded secrets, mobile app security, OWASP MASVS.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/
