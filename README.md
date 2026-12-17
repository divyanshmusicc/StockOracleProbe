# StockOracleProbe

A "stock oracle" probe app for iOS. It answers ~4,000 concrete questions about the
device/process (filesystem, mounts, sysctl, dyld, kernel-backed `proc_*` views,
codesign, sandbox, ObjC runtime, hook fingerprints, env, fork/exec, LaunchServices,
network, WKWebView timing, memory strings) and writes every answer as one JSONL
record. Run the same binary on a **stock** device and on a **modified** device and
diff the two captures: every difference is a leak a detector could use.

Bundle id: `com.oracle.stockprobe` · output: `Documents/oracle_<runID>.jsonl`
(also mirrored to `Documents/oracle_latest.jsonl`).

## Build

Push to `main` (or run the `Build StockOracleProbe IPA` workflow manually).
GitHub Actions builds an unsigned IPA with XcodeGen + xcodebuild and uploads it
as the `stockoracle-ipa` artifact.

## Install / run

1. Sideload the IPA on the device (Sideloadly / AltStore / dev cert).
2. Launch **StockOracle**. The `p0` phase runs automatically and takes ~30-60 s
   (the loopback scan over 65535 ports is the slow part). `p5` and `p30` phases
   re-run a small subset (dyld, proc, env) 5 s and 30 s later — several detectors
   run postponed checks. Backgrounding/foregrounding the app adds `bg`/`fg`
   subset records to the same file.
3. Pull the result (device must stay in foreground, app running):

   ```
   pymobiledevice3 apps pull com.oracle.stockprobe oracle_latest.jsonl .\captures\stock.jsonl --documents
   ```

   (or use Finder file sharing / `pymobiledevice3 apps afc com.oracle.stockprobe`).

## Diff

```
python tools/oracle_diff.py captures/stock.jsonl captures/test.jsonl
```

Output: per-class counts (`OK`, strict `LEAK`, `STOCK-ONLY`, `TEST-ONLY`,
advisory/context diffs) plus the detailed leak list with stock vs test values and
list diffs for `x.names` / `x.ids` / `x.entries`.

## Record format

```json
{"id":"FS|lstat|/var/jb","ph":"p0","cls":"fs","api":"lstat","in":"/var/jb","ret":-1,"err":2,"val":"fail","s":1}
```

- `ph` phase: `p0` (full), `p5`, `p30`, `fg`, `bg` (subsets)
- `s` 1 = strict (must match stock exactly), 0 = context/advisory (values that
  legitimately vary: timing, interfaces, uptime, per-boot ids, VM layout…)
- `val` canonical outcome; `err` errno when `ret < 0`; `x` extra detail (name lists etc.)
- `id` is the alignment key across captures. Path ids use UUID-normalised paths
  (`<UUID>` replaces container UUID components) so two installs align.

## Notes

- **Launch both captures the same way** (tap the home-screen icon). Launching via
  `developer dvt launch` adds `CLASSIC_OVERRIDE` to the environment (and extra
  fds), which shows up as a false diff; mounting the developer disk image also
  adds a `/Developer` mount. Keep the phone off DVT/mounter while measuring.
- `golden/quarantine_ios16.7.16.txt` lists ids excluded from scoring for the
  iPhone X 16.7.16 capture (free-cert signing baseline, Developer Mode on,
  environment-dependent lists, probe's own container files). See
  `golden/README.md` for provenance.
- `DYLD|*` records are special-cased in `oracle_diff.py`: cross-device image lists
  are not bit-identical even stock-vs-stock, so only `apiMatch=0`, duplicates, or
  added non-system image paths count as leaks.
- **Sign both devices the same way.** The probe must be signed with the same kind
  of certificate on the stock device and on the test device (dev cert on both is
  fine; if the test device uses a different signing path, entitlement/signature
  records will diff for reasons unrelated to hiding).
- Strict classes: `fs`, `dir`, `mnt`, `sysctl`, `procargs`, `dyld`, `dladdr`, `sec`,
  `proc`, `objc`, `env`, `fork`, `hook`, `ls`, `web`, `memstr`.
  Context classes (`s:0`): `info`, `net`, `mem`, plus a few per-record exceptions
  (uptime, hostname, boottime, bootsessionuuid, bootargs length-free values…).
- `MEMSTR` scans the process's own readable memory for artifact strings. Tokens are
  stored hex-encoded in the binary (`t00..t31`); the name map lives in
  `tools/oracle_diff.py`. Baseline hits from the probe's own literals are equal on
  both devices; the diff is what matters.
- `PROC|regionPaths`, `PROC|fds`, `DYLD|allinfos`, `DYLD|taskinfo`, `SEC|csops.*`,
  `SEC|sbx.*`, `HOOK|sym|*`, `HOOK|got|*` are the high-signal kernel/hook oracles.
- The `--documents` pull and file sharing need `UIFileSharingEnabled` (set in Info.plist).
