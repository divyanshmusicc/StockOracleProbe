# golden/

Captures stay out of git (they contain device-identifying network info).
Commit only the quarantine file and this note.

## ios-16.7.16 — iPhone10,3 (iPhone X), build 20H392 — probe v2.1 — CLEAN

File (local only): `captures/stock_ios16.7.16.jsonl` — 4,529 records
(p0 = 4,343; p5/p30 subsets = 93 each; bg/fg subsets optional, fire when the app
is backgrounded/foregrounded after p0).

Device: freshly erased, zero user apps, stock-booted. Probe
(`com.oracle.stockprobe.46RMJ35NS9`) installed via Sideloadly (free developer
certificate), launched by **tapping the home-screen icon** (not DVT), phone not
attached to DVT/mounter.

### v2.1 baseline facts (new suites)

- TRAP: 19 decoy files visible (lstat/access/fopen/NSFM), list n=19; symlink
  honeypot visible; self-set DYLD_/JB_/PHANTOM_ env vars read back ok.
- JBSYM: MS* + libSandy_applyProfile* absent; controls (system, posix_spawn,
  dlopen, dlsym, fork, getenv, syscall, ptrace, _dyld_get_image_name) found.
- HOOK|dlopen: 15/15 fail (ENOENT).
- RAWSVC (`svc #0x80`): getpid ok; `/etc/hosts` ok; `/var/jb` -> ENOENT(2)
  (access/open/lstat/statfs); raw sysctlbyname `kern.bootargs` -> EPERM(1);
  `kern.secure_kernel` -> 1; raw sysctl KERN_PROC_PID -> flag=4004004.
- SEC2: csops CDHASH(20) ok; SecCodeCopySelf -67065 / static checkValidity -66996
  (sideload signing baseline, quarantined); extra entitlement keys nil; receipt none.
- MG: ProductType iPhone10,3, HWModelStr D22AP, BoardId 6, ModelNumber MQA62,
  RegulatoryModelNumber A1865, ChipID 32789, ProductVersion 16.7.16, BuildVersion
  20H392, DeviceClass iPhone, ProductName "iPhone OS", DeviceColor "1",
  PasswordProtected 0; SerialNumber/UDID/IMEI nil (sandbox-denied).
- SEC|sbx2: exist:/var/jb denied, exist:/etc/hosts allowed, meta:/var/jb denied,
  fork denied, exec:/bin/sh denied, read:/Applications denied.
- PREBOOT: `n=2` = Cryptexes/App, Cryptexes/OS; jbNames none.
- OBJC2: objc_copyClassNamesForImage(0) n=4; _dyld_for_each_objc_class
  NSString->1, ShadowRuleset/CraneManager/Substitute/Frida/Choicy->0.
- INFO: gethostname "iPhone"; isatty 0/0; os_proc_available_memory ~1.9GB (s=0).
- SYS: kern.osvariant_status = 0xFB1F14E8 (both wrappers agree).

### Quarantined (56 -> 108 ids, see quarantine_ios16.7.16.txt)

- free-cert signing baseline (get-task-allow=1, csops status/blob/cdhash20,
  SecCode/SecStaticCode results, teamid, signingID, receipt)
- Developer Mode is ON on this phone (needed to launch a dev-signed probe), so
  `security.mac.amfi.developer_mode_status` = 1. A pristine consumer stock
  iPhone reads 0; Phantom's forced 0 matches pristine stock, not this capture.
- environment-dependent lists (installed apps, process list, class list,
  loopback ports, probe bundle id, PasswordProtected, SCDynamicStore proxies)
- probe's own container listings (WKWebView caches, oracle_*.jsonl, dyld closure)
- `INFO|proc.globallyUniqueString.len` (varies run to run)

### Cross-device notes for the diff

- `DYLD|*` and `PROC|regionPaths` are special-cased in `oracle_diff.py`:
  whole-list digests are not invariant even stock-vs-stock (different device
  state loads different system frameworks / transient mappings). Only
  apiMatch=0, duplicate image names/headers, or added non-Apple paths count.
- Launch both captures the same way (tap the icon). DVT `launch` adds
  CLASSIC_OVERRIDE (+extra fds); mounting the developer disk image adds a
  `/Developer` hfs mount.
- Timezone string can differ by install (`America/Los_Angeles` vs `US/Pacific`).
- `orphan` phases: if one capture has bg/fg records and the other doesn't,
  those show as STOCK-ONLY/TEST-ONLY for that phase only (not a leak).

### Re-capture procedure

1. Tap StockOracle, keep foreground until `ALL DONE`, background/foreground once.
2. `pymobiledevice3 apps pull com.oracle.stockprobe.46RMJ35NS9 . captures/container_new`
3. copy `container_new/Documents/oracle_latest.jsonl` to `captures/stock_ios16.7.16.jsonl`
4. `python tools/oracle_diff.py captures/stock_ios16.7.16.jsonl captures/<test>.jsonl --quarantine golden/quarantine_ios16.7.16.txt`

Archived locally (not valid goldens): `captures/stock_ios16.7.16_CONTAMINATED_20261217.jsonl`
(pre-erase, `/var/jb` residue), `captures/stock_ios16.7.16_v1.jsonl` (probe v1),
`captures/stock_ios16.7.16_v2pre.jsonl` (v2 before the raw-syscall/ObjC2 fixes).
