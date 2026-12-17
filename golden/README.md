# golden/

Captures stay out of git (they contain device-identifying network info).
Commit only the quarantine file and this note.

## ios-16.7.16 — iPhone10,3 (iPhone X), build 20H392 — 2026-12-17 (CLEAN, after erase)

File (local only): `captures/stock_ios16.7.16.jsonl` — 4,380 records
(p0 = 4,008; p5/p30/bg/fg subsets = 93 each).

Device: freshly erased, zero user apps, stock-booted. Probe
(`com.oracle.stockprobe.46RMJ35NS9`) installed via Sideloadly (free developer
certificate), launched **by tapping the home-screen icon** (not DVT).

Sanity results:
- `FS|lstat|/var/jb` -> ENOENT, no `/var/jb/*` path exists; only 17 control
  paths exist via lstat (`/`, `/Applications`, `/Developer`, `/Library`,
  `/System/Library/...`, `/etc/hosts`, `/private/etc/hosts`, `/private/preboot`,
  `/private/var`, `/sbin`, `/tmp`, `/usr`, `/usr/lib`, `/usr/lib/dyld`, `/var`,
  `/var/containers/Bundle/Application`).
- `/` listing: `.ba .file .mb Applications Developer Library System bin cores dev
  etc private sbin tmp usr var`.
- 471 loaded images at capture time, 0 duplicates, `apiMatch=1`.
- `fork()` -> EPERM(1); `posix_spawn` -> EPERM; `popen` -> ok; `system` -> 127;
  `sandbox_check("syscall-unix",510)` -> -1/EFAULT(14); `proc_pidinfo(1)` -> EPERM.
- `kern.bootargs` -> EPERM(1); `kern.secure_kernel` -> 1; `kern.osversion` 20H392.
- `MEMSTR` baseline: 124 hits / 27 tokens (probe's own literals only).

### Quarantined (see quarantine_ios16.7.16.txt, 56 ids)

- free-cert signing baseline (`get-task-allow=1`, csops status/blob, team id...)
- Developer Mode is ON on this phone (required to launch a dev-signed probe), so
  `security.mac.amfi.developer_mode_status` = 1. A pristine consumer stock
  iPhone reads 0; Phantom's forced 0 matches pristine stock, not this capture.
- environment-dependent lists (installed apps, process list, class list,
  loopback ports, probe bundle id)
- probe's own container listings (WKWebView caches, oracle_*.jsonl, dyld closure)
- `INFO|proc.globallyUniqueString.len` (varies run to run)

### Cross-device notes learned from the clean-vs-old diff

- `DYLD|api.list` / `DYLD|taskinfo`: whole-list digest is NOT invariant even
  stock-vs-stock (different device state loads different system frameworks).
  `oracle_diff.py` special-cases `DYLD|*`: only `apiMatch=0`, duplicate
  names/headers, or added names outside Apple system prefixes count as leaks.
- Launch method changes the environment: DVT `launch` adds `CLASSIC_OVERRIDE` (and
  extra fds); home-screen icon launch does not. Capture the test device the same
  way (tap the icon) and keep the phone disconnected from DVT/mounter while
  measuring (mounting the developer disk image adds a `/Developer` hfs mount).
- Timezone string can differ by install (`America/Los_Angeles` vs `US/Pacific`).
- `PROC|regionPaths` has small run-to-run noise (own dyld4 closure cache,
  transient analyticsd/preferences mmaps) — read its list diff, not just the digest.

### Re-capture procedure

1. Tap StockOracle, keep foreground until `ALL DONE`, background/foreground once.
2. `pymobiledevice3 apps pull com.oracle.stockprobe.46RMJ35NS9 . captures\container_new`
3. copy `container_new\Documents\oracle_latest.jsonl` to `captures\stock_ios16.7.16.jsonl`
4. `python tools/oracle_diff.py captures/stock_ios16.7.16.jsonl captures/<test>.jsonl --quarantine golden/quarantine_ios16.7.16.txt`

Archived locally (not a valid golden): `captures/stock_ios16.7.16_CONTAMINATED_20261217.jsonl`
(first capture, before the erase: data partition still had `/var/jb` symlink,
`/private/preboot/.../jb-r2VYqenM/procursus` tree and the `.com.apple.cm` prefs dir).
