# Coverage & limits of StockOracleProbe

## What the probe measures (v2)

| # | Category | Record ids | Covers | Catches in a hider |
|---|---|---|---|---|
| 1 | Filesystem × API matrix | `FS\|*` | ~210 paths (all public JB-detector path lists + rootless/rootful layouts + Phantom/Talsec/IOSSecuritySuite markers + stock controls) through 14 APIs: NSFileManager.exists, lstat, access F_OK/R_OK, fopen, open, **openat relative to "/"**, opendir, readlink, realpath, getattrlist, getxattr, listxattr, statfs, statvfs, NSURL resource value, NSData read | path-list hooks that miss an API, non-canonical paths, errno mismatches |
| 2 | Directory listings | `DIR\|*` | `/`, `/var`, `/usr/lib`, `/private/preboot`, home, `Library/*`, bundle, tmp, Documents via 7 APIs: NSFileManager, readdir, **getdirentries64**, scandir, glob, fts, **getattrlistbulk** | readdir-only filters, raw-dirent bypasses |
| 3 | Rootless preboot payload | `PREBOOT\|*` | children of `/private/preboot` and their entries (`jb-*`, `procursus`...) with the 64-hex boot dir normalised | palera1n/Dopamine rootless payload directories |
| 4 | Mounts | `MNT\|*` | getfsstat, getmntinfo (full table digest + flags), statfs/statvfs on 7 paths | hidden mounts, flag changes |
| 5 | Sysctl / kernel tunables | `SYS\|byname\|*`, `SYS\|mib\|*` | 30 names through **both** sysctlbyname and sysctlnametomib+sysctl (hw.*, kern.osversion/osproductversion/bootargs/secure_kernel/osvariant_status/boottime/bootsessionuuid, security.mac.amfi.developer_mode_status, vm.pagesize...) | one-wrapper-only hooks, wrong forced values |
| 6 | Kernel process views | `SYS\|kern.proc.all\|*`, `SYS\|kern.proc.pid.self`, `SYS\|procargs2` | KERN_PROC_ALL, KERN_PROC_PID self (flags incl. P_TRACED), **KERN_PROCARGS2** (argv + env of exec time) | process hiding, env scrubbing gaps |
| 7 | Direct API identity | `INFO\|*` | UIDevice, uname, UIScreen, NSProcessInfo, NSLocale, NSTimeZone, NSBundle, path APIs, uid/ppid, NSUserName, processName, hostName, gethostname, isatty, availMemory | wrapper-vs-sysctl incoherence, HOME/TMPDIR shape (Crane nesting) |
| 8 | dyld | `DYLD\|*`, `DLADDR\|*` | `_dyld_image_count/name/header/slide` (full list, duplicate names, duplicate headers), index-0 identity, `_dyld_get_all_image_infos` (dlsym), `task_info(TASK_DYLD_INFO)` copy + apiMatch, dladdr provenance of 60 symbols | duplicate/fake image entries, name masking, task_info copies |
| 9 | VM map (advisory) | `VM\|regions` | vm_region_64 walk: region counts, exec non-shared-cache regions, rwx | anonymous executable trampolines/regions |
| 10 | Memory strings | `MEMSTR\|scan`, `MEMSTR\|hit\|tNN` | scans own readable memory for 32 artifact tokens (hex-encoded in the binary) | loaded tweak strings left in memory |
| 11 | Codesign / entitlements / sandbox | `SEC\|*`, `SEC2\|*` | SecTask entitlements (20 keys, singular + plural), SecTaskCopySigningIdentifier, csops STATUS + CDHASH(20) + PIDOFFSET + ENTITLEMENTS_BLOB + BLOB + IDENTITY + TEAMID + DER_ENTITLEMENTS + VALIDATION_CATEGORY, **SecCodeCopySelf / SecCodeCopySigningInformation / SecCodeCheckValidity / SecStaticCodeCreateWithPath / SecStaticCodeCheckValidity**, appStoreReceiptURL, sandbox_check (mach-lookup ×10, file-read, file-test-existence, file-read-metadata, process-fork, process-exec, syscall-unix 510), task_for_pid self/pid1, csops foreign | rewritten flags that miss an op/blob, fake entitlement lookups, sandbox answer spoofing |
| 12 | Kernel-backed process introspection | `PROC\|*` | proc_pidinfo LISTFDS + per-fd **PROC_PIDFDVNODEPATHINFO** paths, **PROC_PIDREGIONPATHINFO** region-path map, proc_regionfilename, proc_name, proc_pidpath, proc_listpids, proc_pidinfo(pid 1) | open fds pointing at tweak logs/prefs, loaded-image paths (`/var/jb/...`) visible to the kernel |
| 13 | ObjC runtime | `OBJC\|*`, `OBJC2\|*` | objc_getClass + NSClassFromString over 30 JB/helper class names, objc_getClassList/objc_copyClassList counts + suspicious filter, IMP provenance (dladdr) of 17 sensitive methods, objc_copyClassNamesForImage(0), `_dyld_for_each_objc_class` (dyld private closure) | class-name lookup filters, swizzled IMP location leaks |
| 14 | Hook / tamper fingerprints | `HOOK\|sym\|*`, `HOOK\|got\|*`, `JBSYM\|*`, `HOOK\|dlopen\|*` | dlsym presence + first-16-byte prologue fingerprint of 65 libc/shared-cache functions, **GOT-vs-dlsym equality for 41 imported functions**, dlsym over 9 bypass-tool symbols + 9 controls, dlopen() of 15 JB libraries | inline hooks (prologue bytes), GOT rebinds (GOT≠dlsym), masked dlsym, loadable JB libs |
| 15 | Raw syscall path | `RAWSVC\|*` | `svc #0x80` compiled into the probe: getpid, access, open, lstat, statfs, sysctlbyname (bootargs/secure_kernel), sysctl KERN_PROC_PID on `/var/jb` and controls | libc-level hooks bypassed, raw-syscall stub patches |
| 16 | Honeypots / behavioral traps | `TRAP\|*` | creates 19 files in tmp with marker-looking names (Cydia.app, libsubstrate.dylib, Phantom.log, Shadow, frida, .jbroot...), a symlink, then lstat/access/fopen/NSFM/list; **sets DYLD_/JB_/PHANTOM_ env vars itself and reads them back** | substring-based path hiders, blanket env filters |
| 17 | Environment | `ENV\|*` | `_NSGetEnviron` + getenv over 17 keys + NSProcessInfo.environment (keys digest, suspicious-key filter) | DYLD_*/JB_*/PHANTOM_* leftovers, HOME/TMPDIR mismatches |
| 18 | fork / exec / ptrace | `FORK\|*` | fork(), dlsym(fork)(), posix_spawn(/bin/sh), system, popen, ptrace(PT_DENY_ATTACH) with exact return + errno | over-blocking with wrong errno (ENOSYS vs EPERM), fork checks |
| 19 | LaunchServices / URL schemes | `LS\|*` | canOpenURL for 13 schemes, LSApplicationWorkspace: defaultWorkspace, allInstalledApplications, installedApplications, installedPlugins, applicationsAvailableForOpeningURL, applicationForURL | JB apps visible in listings / schemes |
| 20 | Network | `NET\|*` | getifaddrs (interfaces/MAC/IPv4), CNCopySupportedInterfaces, CNCopyCurrentNetworkInfo(en0), CFNetworkCopySystemProxySettings (keys + __SCOPED__), SCDynamicStoreCopyProxies, loopback scan of all 65535 ports | VPN/proxy tells, open JB/Frida ports |
| 21 | WebKit timing | `WEB\|timing` | hidden WKWebView load of the Talsec timing page, 3 runs | WebContent-process tampering timing probe |
| 22 | MobileGestalt | `MG\|copy\|*` | MGCopyAnswer values for 20 keys (ProductType, HardwareModel, BoardId, ProductVersion...) | MG spoof vs sysctl/UIDevice incoherence |
| 23 | Phases | `p5/p30/bg/fg` | dyld + proc + env subset re-run 5 s / 30 s after p0 and on background/foreground | postponed checks, state that changes after launch |

## What no in-process oracle can see (and why that's fine)

- **Server-side / out-of-band signals**: DeviceCheck / App Attest attestations, Apple ID / receipt validation, network reputation, behavioral analytics. Not local tells; a clean local device answers the same.
- **Other processes / daemons / kernel memory**: a sandboxed app can't read them; it can only ask kernel APIs (proc_*, sysctl, csops, sandbox_check), all of which the probe covers.
- **Proprietary composite logic & obfuscated SDK heuristics** (FreeRASP, banking SDKs): covered by running the real detector apps and by raw observation diffs, not by a fixed API list.
- **Unknown unknowns**: new detector tricks appear over time; the probe is versioned — every newly discovered vector becomes a numbered probe id and is re-captured.

## Known caveats baked into the golden

See `golden/quarantine_ios16.7.16.txt`: free-cert signing baseline, Developer Mode on, environment-dependent lists, probe's own container files.
