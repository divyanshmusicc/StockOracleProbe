# golden/

Captures are kept out of git (they contain device-identifying network info).
Commit only the quarantine files and this note.

## ios-16.7.16 — iPhone10,3 (iPhone X), build 20H392 — 2026-12-17

File (local only): `captures/stock_ios16.7.16.jsonl` — 4,194 records
(p0 = 4,008, p5/p30 subsets = 93 each). Probe installed via Sideloadly with a
free developer certificate (bundle id `com.oracle.stockprobe.46RMJ35NS9`).

### State of the device at capture time

- Stock-booted (no jailbreak processes in `dvt proclist`; sandbox behaves stock:
  `fork()` -> EPERM, `proc_pidinfo(1)` -> EPERM, `/var` and `/Applications`
  listings -> EPERM).
- **BUT the data partition still carries leftover rootless-layout jailbreak
  artifacts** (presumably from an earlier palera1n rootless session):
  - `/var/jb` is a symlink to
    `/private/preboot/6DEB9D72…89CA/jb-r2VYqenM/procursus`
  - ~30 paths under `/var/jb/…` exist (Sileo.app, TweakInject,
    libsubstrate.dylib -> libellekit.dylib, libhooker.dylib,
    Library/MobileSubstrate/DynamicLibraries, Library/Preferences/Phantom, …)
  - `/private/var/mobile/Library/Preferences/.com.apple.cm` exists
    (old Phantom/tweak state dir, owner mobile:mobile 0775)
- Probe signing baseline: `get-task-allow = 1`, team-suffixed bundle id, no
  App Store receipt (not representative of an App Store-signed target app).
- Developer Mode is ON (required to run the sideloaded probe).
- Loopback ports open at capture time: 1080, 1082, 1083, 8021, 49152
  (Shadowrocket local proxy + system).

`quarantine_ios16.7.16.txt` excludes every record touched by these facts
(768 of 4,008 p0 ids). Everything else (3,235 strict ids) diffed clean against
a second run on the same device (only noise left: `PROC|regionPaths` own
dyld4 cache / transient analyticsd mapping, fixed for future builds).

### How to re-capture on a clean stock device

1. Erase the device (or delete `/var/jb` + the `jb-*` preboot dir + the
   `.com.apple.cm` prefs via a checkm8 ramdisk).
2. Sideload `StockOracleProbe.ipa` (Sideloadly), launch, wait for `ALL DONE`.
3. `pymobiledevice3 apps pull <bundle-id> Documents "captures" ` (whole
   container pull; `--documents` did not work for us) and copy
   `oracle_latest.jsonl` to `captures/stock_ios16.7.16.jsonl`.
4. `python tools/oracle_diff.py captures/stock_ios16.7.16.jsonl captures/<test>.jsonl --quarantine golden/quarantine_ios16.7.16.txt`
