// OracleSuitesFS.m - filesystem, directory-listing and mount probes.
#import "OracleCore.h"
#import <Foundation/Foundation.h>
#import <sys/stat.h>
#import <sys/types.h>
#import <sys/mount.h>
#import <sys/attr.h>
#import <sys/xattr.h>
#import <fcntl.h>
#import <dirent.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <stddef.h>
#import <glob.h>
#import <dlfcn.h>

#if __has_include(<sys/statvfs.h>)
#include <sys/statvfs.h>
#define OR_HAVE_STATVFS 1
#endif
#if __has_include(<fts.h>)
#include <fts.h>
#define OR_HAVE_FTS 1
#endif

static void OREmit(NSString *cid, NSString *cls, NSString *api, id input,
                   long long ret, int err, NSString *val, NSDictionary *ext, BOOL strict) {
    [[Oracle shared] emit:cid cls:cls api:api in:input ret:ret err:err val:val ext:ext strict:strict];
}

// ---------------------------------------------------------------------------
// Probe path list: union of common jailbreak-detection path lists + known
// artifact locations for rootless/rootful layouts + a set of stock control
// paths (must stay visible on every device).
// ---------------------------------------------------------------------------
static const char *kProbePaths[] = {
    // rootless prefixes and artifact locations
    "/var/jb", "/var/jb/", "/var/jb/usr", "/var/jb/usr/bin", "/var/jb/usr/lib",
    "/var/jb/usr/lib/libsubstrate.dylib", "/var/jb/usr/lib/libellekit.dylib",
    "/var/jb/usr/lib/libhooker.dylib", "/var/jb/usr/lib/libsubstitute.dylib",
    "/var/jb/usr/lib/TweakInject", "/var/jb/usr/libexec", "/var/jb/Library",
    "/var/jb/Library/LaunchDaemons", "/var/jb/Library/MobileSubstrate",
    "/var/jb/Library/MobileSubstrate/DynamicLibraries",
    "/var/jb/Library/MobileSubstrate/DynamicLibraries/Phantom.dylib",
    "/var/jb/Library/MobileSubstrate/DynamicLibraries/Phantom.plist",
    "/var/jb/Library/MobileSubstrate/DynamicLibraries/Crane.dylib",
    "/var/jb/Library/libSandy/Phantom-Profile.plist",
    "/var/jb/Library/Preferences/Phantom",
    "/var/jb/Library/Preferences/Phantom/vakiller_carriers.json",
    "/var/jb/etc/rc.d", "/var/jb/.procursus_strapped", "/var/jb/Applications",
    "/var/jb/Applications/Sileo.app", "/var/jb/Applications/Sileo.app/Sileo",
    "/var/jb/var/mobile/Library/Preferences/.com.apple.cm",
    "/var/jb/var/mobile/Library/Preferences/.com.apple.cm/com.phantom.prefs.plist",
    "/var/jb/var/mobile/Library/Logs/.com.apple.cm.log",
    "/var/jb/usr/lib/libcrane.dylib", "/var/jb/usr/bin/dpkg", "/var/jb/usr/bin/apt",
    "/var/jb/bin",
    // preboot / rootless payloads
    "/private/preboot", "/private/preboot/jb", "/private/preboot/procursus",
    // rootful / legacy substrate paths
    "/Library/MobileSubstrate", "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/CydiaSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/Library/MobileSubstrate/DynamicLibraries/Phantom.dylib",
    "/Library/MobileSubstrate/DynamicLibraries/SSLKillSwitch2.plist",
    "/Library/MobileSubstrate/DynamicLibraries/PreferenceLoader.plist",
    "/Library/MobileSubstrate/DynamicLibraries/PreferenceLoader.dylib",
    "/Library/Filza",
    "/Library/PreferenceBundles/LibertyPref.bundle",
    "/Library/PreferenceBundles/ShadowPreferences.bundle",
    "/Library/PreferenceBundles/ABypassPrefs.bundle",
    "/Library/PreferenceBundles/FlyJBPrefs.bundle",
    "/Library/PreferenceBundles/Cephei.bundle",
    "/Library/PreferenceBundles/SubstitutePrefs.bundle",
    "/Library/PreferenceBundles/libhbangprefs.bundle",
    "/Library/BawAppie/ABypass", "/Library/TweakInject", "/Library/Themes",
    "/Library/Activator", "/Library/SBSettings",
    // /usr artifacts
    "/usr/lib/libsubstrate.dylib", "/usr/lib/libsubstitute.dylib", "/usr/lib/substitute",
    "/usr/lib/substrate", "/usr/lib/TweakInject", "/usr/lib/libhooker.dylib",
    "/usr/lib/libellekit.dylib", "/usr/lib/libblackjack.dylib", "/usr/lib/libjailbreak.dylib",
    "/usr/lib/ABDYLD.dylib", "/usr/lib/ABSubLoader.dylib", "/usr/lib/frida",
    "/usr/lib/libcycript.dylib", "/usr/lib/cycript0.9", "/usr/libexec/cydia",
    "/usr/libexec/cydia/firmware.sh", "/usr/libexec/ssh-keysign", "/usr/libexec/sftp-server",
    "/usr/sbin/sshd", "/usr/sbin/frida-server", "/usr/bin/ssh", "/usr/bin/palera1n-helper",
    "/usr/arm-apple-darwin9", "/usr/include", "/usr/share/jailbreak",
    "/usr/share/jailbreak/injectme.plist",
    // etc
    "/etc/apt", "/etc/apt/sources.list.d/sileo.sources", "/etc/apt/sources.list.d/electra.list",
    "/etc/apt/undecimus/undecimus.list", "/etc/ssh/sshd_config", "/etc/apt/preferences.d",
    // var
    "/var/lib", "/var/lib/dpkg", "/var/lib/dpkg/status", "/var/lib/cydia", "/var/lib/undecimus",
    "/var/lib/undecimus/apt", "/var/cache/apt", "/var/cache/apt/archives", "/var/log/apt",
    "/var/log/syslog", "/var/tmp/cydia.log", "/var/binpack",
    "/var/binpack/Applications/loader.app", "/var/stash", "/var/Liy",
    "/var/Liy/.procursus_strapped", "/var/.jbroot", "/var/.jbroot-000000",
    "/var/jb/.installed_palera1n", "/var/containers/Bundle/Application",
    // root-level
    "/bin/bash", "/bin/sh", "/jb", "/jb/lzma", "/jb/offsets.plist", "/jb/jailbreakd.plist",
    "/jb/amfid_payload.dylib", "/jb/libjailbreak.dylib", "/.bootstrapped_electra",
    "/.installed_unc0ver", "/.cydia_no_stash", "/.file", "/.file/", "/cores/binpack",
    "/cores/binpack/Applications", "/Developer",
    // Applications
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Applications/Saily.app", "/Applications/Filza.app", "/Applications/Installer.app",
    "/Applications/Dopamine.app", "/Applications/palera1nLoader.app",
    "/Applications/TrollStore.app", "/Applications/CraneApplication.app",
    "/Applications/blackra1n.app", "/Applications/WinterBoard.app", "/Applications/Icy.app",
    "/Applications/RockApp.app", "/Applications/SBSettings.app", "/Applications/FakeCarrier.app",
    "/Applications/MxTube.app", "/Applications/IntelliScreen.app", "/Applications/FlyJB.app",
    "/Applications/CocoaTop.app", "/Applications/NewTerm.app", "/Applications/NewTerm3.app",
    // per-user preference / log artifacts (current + private-prefixed)
    "/var/mobile/Library/Preferences/com.opa334.Dopamine.plist",
    "/var/mobile/Library/Preferences/com.samiiau.loader.plist",
    "/var/mobile/Library/Preferences/com.roothide.pref.plist",
    "/var/mobile/Library/Preferences/me.jjolano.shadow.plist",
    "/var/mobile/Library/Preferences/com.opa334.craneprefs.plist",
    "/var/mobile/Library/Preferences/ABPattern",
    "/var/mobile/Library/Preferences/.com.apple.cm",
    "/var/mobile/Library/Preferences/.com.apple.cm/Containers.plist",
    "/var/mobile/Library/Preferences/.com.apple.cm/com.phantom.prefs.plist",
    "/var/mobile/Library/Preferences/.com.apple.cm/com.phantom-com.burbn.instagram.plist",
    "/var/mobile/Library/Preferences/.com.apple.cm/PendingLaunch.plist",
    "/var/mobile/Library/Logs/.com.apple.cm.log", "/var/mobile/Library/Logs/Phantom.log",
    "/var/mobile/Library/Logs/Ghost16.log", "/var/mobile/Library/Logs/XPrefsFix.log",
    "/var/mobile/Library/Logs/IGPrefsFix.log", "/var/mobile/Library/Logs/PhantomDeep.log",
    "/var/mobile/Library/Logs/XAntiDebug.log",
    "/var/mobile/Library/SBSettings/Themes",
    "/var/mobile/Documents/PhantomIGPrefsFix.disabled",
    "/private/var/mobile/Library/Preferences/.com.apple.cm",
    "/private/var/mobile/Library/Logs/.com.apple.cm.log",
    "/private/var/mobile/Library/Preferences/com.opa334.craneprefs.plist",
    "/private/var/stash", "/private/var/lib/cydia", "/private/var/lib/apt",
    "/private/var/cache/apt", "/private/var/log/syslog", "/private/var/tmp/cydia.log",
    // extra stock / sandbox-probe paths
    "/Library/Ringtones", "/Library/Wallpaper", "/usr/share", "/private/var/mobile/Library/SMS",
    "/var/mobile/Library/SMS",
    // stock control paths (expected to exist on every device; must never be hidden)
    "/", "/var", "/private/var", "/Applications", "/Library", "/usr", "/usr/lib",
    "/usr/lib/libSystem.B.dylib", "/usr/lib/dyld",
    "/System/Library/CoreServices/SystemVersion.plist", "/System/Library/LaunchDaemons",
    "/etc/hosts", "/bin/launchctl", "/private/etc/hosts", "/sbin", "/tmp",
    NULL
};

static void ORSuiteFS(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    static int rootfd = -2;
    if (rootfd == -2) rootfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    for (int pi = 0; kProbePaths[pi]; pi++) {
        const char *path = kProbePaths[pi];
        @autoreleasepool {
            NSString *p = [NSString stringWithUTF8String:path];
            struct stat st;
            int r, e;

            // 1. NSFileManager fileExistsAtPath:isDirectory:
            {
                BOOL isDir = NO;
                BOOL ex = [fm fileExistsAtPath:p isDirectory:&isDir];
                OREmit([NSString stringWithFormat:@"FS|fmExists|%s", path], @"fs", @"NSFileManager.fileExists", p,
                       ex ? (isDir ? 2 : 1) : 0, 0, ex ? (isDir ? @"dir" : @"file") : @"absent", nil, YES);
            }
            // 2. lstat
            {
                memset(&st, 0, sizeof st); errno = 0;
                r = lstat(path, &st); e = errno;
                NSString *val = (r == 0)
                    ? [NSString stringWithFormat:@"t=%d,m=%04o,u=%u,g=%u", (int)(st.st_mode & S_IFMT),
                                                 (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid]
                    : @"fail";
                OREmit([NSString stringWithFormat:@"FS|lstat|%s", path], @"fs", @"lstat", p, r, e, val, nil, YES);
            }
            // 3. access(F_OK) and access(R_OK)
            {
                errno = 0; r = access(path, F_OK); e = errno;
                OREmit([NSString stringWithFormat:@"FS|access.FOK|%s", path], @"fs", @"access(F_OK)", p, r, e, r == 0 ? @"ok" : @"fail", nil, YES);
                errno = 0; r = access(path, R_OK); e = errno;
                OREmit([NSString stringWithFormat:@"FS|access.ROK|%s", path], @"fs", @"access(R_OK)", p, r, e, r == 0 ? @"ok" : @"fail", nil, YES);
            }
            // 4. fopen "r"
            {
                errno = 0; FILE *fp = fopen(path, "r"); e = errno;
                if (fp) fclose(fp);
                OREmit([NSString stringWithFormat:@"FS|fopen|%s", path], @"fs", @"fopen(r)", p, fp ? 0 : -1, fp ? 0 : e, fp ? @"opened" : @"fail", nil, YES);
            }
            // 5. open(O_RDONLY)
            {
                errno = 0; int fd = open(path, O_RDONLY | O_CLOEXEC); e = errno;
                if (fd >= 0) close(fd);
                OREmit([NSString stringWithFormat:@"FS|open|%s", path], @"fs", @"open(O_RDONLY)", p, fd >= 0 ? 0 : -1, fd >= 0 ? 0 : e, fd >= 0 ? @"opened" : @"fail", nil, YES);
            }
            // 6. openat rooted at "/" with a RELATIVE path (canonicalisation bypass probe)
            {
                const char *rel = (path[0] == '/') ? path + 1 : path;
                errno = 0; int fd = (rootfd >= 0) ? openat(rootfd, rel, O_RDONLY | O_CLOEXEC) : -2; e = errno;
                if (fd >= 0) close(fd);
                OREmit([NSString stringWithFormat:@"FS|openat.rel|%s", path], @"fs", @"openat(rootfd,rel)", p, fd >= 0 ? 0 : -1, fd >= 0 ? 0 : e, fd >= 0 ? @"opened" : @"fail", nil, YES);
            }
            // 7. opendir
            {
                errno = 0; DIR *dp = opendir(path); e = errno;
                if (dp) closedir(dp);
                OREmit([NSString stringWithFormat:@"FS|opendir|%s", path], @"fs", @"opendir", p, dp ? 0 : -1, dp ? 0 : e, dp ? @"opened" : @"fail", nil, YES);
            }
            // 8. readlink
            {
                char lb[1024]; memset(lb, 0, sizeof lb); errno = 0;
                ssize_t n = readlink(path, lb, sizeof(lb) - 1); e = errno;
                NSString *val = (n >= 0) ? [NSString stringWithFormat:@"->%s", lb] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|readlink|%s", path], @"fs", @"readlink", p, (long long)n, e, val, nil, YES);
            }
            // 9. realpath
            {
                char rb[4096]; errno = 0;
                char *rp = realpath(path, rb); e = errno;
                NSString *val = rp ? [NSString stringWithFormat:@"->%@", ORNormPath([NSString stringWithUTF8String:rb])] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|realpath|%s", path], @"fs", @"realpath", p, rp ? 0 : -1, rp ? 0 : e, val, nil, YES);
            }
            // 10. getattrlist
            {
                struct attrlist al; memset(&al, 0, sizeof al);
                al.bitmapcount = ATTR_BIT_MAP_COUNT;
                al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_OWNERID | ATTR_CMN_GRPID;
                char ab[1024]; errno = 0;
                r = getattrlist(path, &al, ab, sizeof ab, 0); e = errno;
                OREmit([NSString stringWithFormat:@"FS|getattrlist|%s", path], @"fs", @"getattrlist", p, r, e, r == 0 ? @"ok" : @"fail", nil, YES);
            }
            // 11. getxattr("com.apple.quarantine") and listxattr
            {
                errno = 0; ssize_t gx = getxattr(path, "com.apple.quarantine", NULL, 0, 0, 0); e = errno;
                NSString *val = (gx >= 0) ? [NSString stringWithFormat:@"sz=%zd", gx] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|getxattr|%s", path], @"fs", @"getxattr(quarantine)", p, (long long)gx, e, val, nil, YES);
                errno = 0; ssize_t lx = listxattr(path, NULL, 0, 0); e = errno;
                NSString *val2 = (lx >= 0) ? [NSString stringWithFormat:@"sz=%zd", lx] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|listxattr|%s", path], @"fs", @"listxattr", p, (long long)lx, e, val2, nil, YES);
            }
            // 12. statfs / statvfs
            {
                struct statfs sfs; memset(&sfs, 0, sizeof sfs); errno = 0;
                r = statfs(path, &sfs); e = errno;
                NSString *val = (r == 0) ? [NSString stringWithFormat:@"type=%s,flags=%x", sfs.f_fstypename, (unsigned)sfs.f_flags] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|statfs|%s", path], @"fs", @"statfs", p, r, e, val, nil, YES);
#ifdef OR_HAVE_STATVFS
                struct statvfs sv; memset(&sv, 0, sizeof sv); errno = 0;
                r = statvfs(path, &sv); e = errno;
                NSString *val2 = (r == 0) ? [NSString stringWithFormat:@"flags=%lx,bsize=%lu", (unsigned long)sv.f_flag, (unsigned long)sv.f_bsize] : @"fail";
                OREmit([NSString stringWithFormat:@"FS|statvfs|%s", path], @"fs", @"statvfs", p, r, e, val2, nil, YES);
#endif
            }
            // 13. NSURL getResourceValue
            {
                NSURL *u = [NSURL fileURLWithPath:p];
                id v = nil; NSError *nerr = nil;
                BOOL ok = [u getResourceValue:&v forKey:NSURLIsRegularFileKey error:&nerr];
                NSString *val = ok ? [NSString stringWithFormat:@"ok,reg=%@", [v description] ?: @"?"]
                                   : [NSString stringWithFormat:@"fail,code=%ld", (long)nerr.code];
                OREmit([NSString stringWithFormat:@"FS|nsurlRes|%s", path], @"fs", @"NSURL.getResourceValue", p, ok ? 0 : -1, 0, val, nil, YES);
            }
            // 14. NSData read
            {
                NSError *derr = nil;
                NSData *nd = [NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:&derr];
                NSString *val = nd ? [NSString stringWithFormat:@"ok,len=%lu", (unsigned long)nd.length]
                                   : [NSString stringWithFormat:@"fail,code=%ld", (long)derr.code];
                OREmit([NSString stringWithFormat:@"FS|nsdata|%s", path], @"fs", @"NSData.dataWithContentsOfFile", p, nd ? 0 : -1, 0, val, nil, YES);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Directory listing probes
// ---------------------------------------------------------------------------
typedef ssize_t (*ORGetDirentFn)(int, void *, size_t, off_t *);

static ORGetDirentFn ORGetDirent(void) {
    static ORGetDirentFn fn = NULL;
    static BOOL looked = NO;
    if (!looked) {
        looked = YES;
        void *p = dlsym(RTLD_DEFAULT, "getdirentries64");
        if (!p) p = dlsym(RTLD_DEFAULT, "__getdirentries64");
        if (!p) p = dlsym(RTLD_DEFAULT, "getdirentries");
        fn = (ORGetDirentFn)p;
    }
    return fn;
}

static NSArray<NSString *> *ORListViaGetdirentries(const char *path, int *errOut) {
    *errOut = 0;
    ORGetDirentFn fn = ORGetDirent();
    if (!fn) { *errOut = -999; return nil; }
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { *errOut = errno; return nil; }
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    off_t base = 0;
    int guard = 0;
    char buf[8192];
    for (;;) {
        errno = 0;
        ssize_t n = fn(fd, buf, sizeof(buf), &base);
        if (n < 0) { if (errno == EINTR) continue; *errOut = errno; break; }
        if (n == 0) break;
        char *p = buf;
        char *end = buf + n;
        while (p + offsetof(struct dirent, d_name) < end) {
            struct dirent *dp = (struct dirent *)p;
            if (dp->d_reclen == 0) break;
            const char *nm = dp->d_name;
            if (nm[0] && strcmp(nm, ".") != 0 && strcmp(nm, "..") != 0) {
                NSString *s = [NSString stringWithUTF8String:nm];
                if (s) [names addObject:s];
            }
            p += dp->d_reclen;
        }
        if (++guard > 4000) break;
    }
    close(fd);
    return names;
}

static NSArray<NSString *> *ORListViaScandir(const char *path, int *errOut) {
    *errOut = 0;
    struct dirent **list = NULL;
    int n = scandir(path, &list, NULL, alphasort);
    if (n < 0) { *errOut = errno; return nil; }
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (int i = 0; i < n; i++) {
        const char *nm = list[i]->d_name;
        if (nm && strcmp(nm, ".") != 0 && strcmp(nm, "..") != 0) {
            NSString *s = [NSString stringWithUTF8String:nm];
            if (s) [names addObject:s];
        }
        free(list[i]);
    }
    free(list);
    return names;
}

static NSArray<NSString *> *ORListViaGlob(const char *path, int *errOut, int *globRet) {
    char pat[1200];
    size_t l = strlen(path);
    if (l && path[l - 1] == '/') snprintf(pat, sizeof pat, "%s*", path);
    else snprintf(pat, sizeof pat, "%s/*", path);
    glob_t g; memset(&g, 0, sizeof g);
    errno = 0;
    int r = glob(pat, GLOB_NOSORT, NULL, &g);
    *errOut = errno; *globRet = r;
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if (r == 0) {
        for (size_t i = 0; i < g.gl_pathc; i++) {
            const char *gp = g.gl_pathv[i];
            const char *base = strrchr(gp, '/');
            base = base ? base + 1 : gp;
            NSString *s = [NSString stringWithUTF8String:base];
            if (s) [names addObject:s];
        }
    }
    globfree(&g);
    return names;
}

#ifdef OR_HAVE_FTS
static NSArray<NSString *> *ORListViaFTS(const char *path, int *errOut, int *totalOut) {
    *errOut = 0; *totalOut = 0;
    char *argvv[2] = {(char *)path, NULL};
    FTS *ft = fts_open(argvv, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!ft) { *errOut = errno; return nil; }
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    FTSENT *ent;
    int total = 0;
    while ((ent = fts_read(ft)) != NULL) {
        total++;
        if (ent->fts_level >= 1 && ent->fts_name && ent->fts_name[0]) {
            NSString *s = [NSString stringWithUTF8String:ent->fts_name];
            if (s) [names addObject:s];
        }
        if (total >= 400) break;
    }
    fts_close(ft);
    *totalOut = total;
    return names;
}
#endif

static int ORCountBulk(const char *path, int *errOut) {
    *errOut = 0;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { *errOut = errno; return -1; }
    struct attrlist al; memset(&al, 0, sizeof al);
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
    char buf[16384];
    int total = 0, loops = 0;
    for (;;) {
        errno = 0;
        int n = getattrlistbulk(fd, &al, buf, sizeof buf, 0);
        if (n < 0) { if (errno == EINTR) continue; *errOut = errno; break; }
        if (n == 0) break;
        total += n;
        if (++loops > 2000) break;
    }
    close(fd);
    return total;
}

static void OREmitDirList(NSString *api, NSString *key, NSString *rawPath, NSArray<NSString *> *names, int err) {
    NSString *cid = [NSString stringWithFormat:@"DIR|%@|%@", api, key];
    if (!names) {
        OREmit(cid, @"dir", api, rawPath, -1, err, @"fail", nil, YES);
        return;
    }
    NSDictionary *ex = ORListExtra(names, 300);
    NSString *val = [NSString stringWithFormat:@"n=%@,d=%@", ex[@"n"], ex[@"d"]];
    OREmit(cid, @"dir", api, rawPath, (long long)names.count, 0, val, ex, YES);
}

static void ORSuiteDIR(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *dirs = [NSMutableArray array];
    const char *fixed[] = {
        "/", "/var", "/private/var", "/Applications", "/Library", "/usr", "/usr/lib",
        "/usr/libexec", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/etc",
        "/System/Library/LaunchDaemons", "/var/mobile", "/var/mobile/Library",
        "/var/mobile/Library/Preferences", "/var/mobile/Library/Logs",
        "/var/mobile/Containers/Data/Application", "/private/preboot", "/tmp", "/var/tmp",
        "/private/etc", "/Library/Application Support", "/usr/share", NULL
    };
    for (int i = 0; fixed[i]; i++) [dirs addObject:[NSString stringWithUTF8String:fixed[i]]];
    [dirs addObject:NSHomeDirectory()];
    for (NSString *sub in @[@"Library", @"Library/Caches", @"Library/Preferences", @"Library/Application Support", @"Library/Logs"]) {
        [dirs addObject:[NSHomeDirectory() stringByAppendingPathComponent:sub]];
    }
    [dirs addObject:NSBundle.mainBundle.bundlePath];
    [dirs addObject:NSTemporaryDirectory()];
    [dirs addObject:[[NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] copy]];

    for (NSString *raw in dirs) {
        @autoreleasepool {
            const char *path = raw.UTF8String;
            NSString *key = ORNormPath(raw);
            // stat + access
            struct stat st; memset(&st, 0, sizeof st); errno = 0;
            int r = lstat(path, &st); int e = errno;
            NSString *sval = (r == 0) ? [NSString stringWithFormat:@"t=%d,m=%04o,u=%u,g=%u", (int)(st.st_mode & S_IFMT), (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid] : @"fail";
            OREmit([NSString stringWithFormat:@"DIR|stat|%@", key], @"dir", @"lstat", raw, r, e, sval, nil, YES);
            errno = 0; r = access(path, R_OK | X_OK); e = errno;
            OREmit([NSString stringWithFormat:@"DIR|access|%@", key], @"dir", @"access(RX)", raw, r, e, r == 0 ? @"ok" : @"fail", nil, YES);

            // NSFileManager
            NSError *nerr = nil;
            NSArray<NSString *> *ns = [fm contentsOfDirectoryAtPath:raw error:&nerr];
            if (ns) OREmitDirList(@"listNS", key, raw, ns, 0);
            else OREmitDirList(@"listNS", key, raw, nil, (int)nerr.code);

            // opendir/readdir
            {
                DIR *dp = opendir(path);
                if (!dp) {
                    OREmitDirList(@"readdir", key, raw, nil, errno);
                } else {
                    NSMutableArray<NSString *> *names = [NSMutableArray array];
                    struct dirent *de;
                    errno = 0;
                    while ((de = readdir(dp)) != NULL && names.count < 4000) {
                        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                        NSString *s = [NSString stringWithUTF8String:de->d_name];
                        if (s) [names addObject:s];
                    }
                    int ee = errno;
                    closedir(dp);
                    OREmitDirList(@"readdir", key, raw, names, ee);
                }
            }
            // getdirentries
            {
                int ee = 0;
                NSArray<NSString *> *ns2 = ORListViaGetdirentries(path, &ee);
                if (ORGetDirent() == NULL) OREmit([NSString stringWithFormat:@"DIR|getdirentries|%@", key], @"dir", @"getdirentries", raw, -1, -1, @"nofn", nil, YES);
                else OREmitDirList(@"getdirentries", key, raw, ns2, ee);
            }
            // scandir
            {
                int ee = 0;
                NSArray<NSString *> *ns2 = ORListViaScandir(path, &ee);
                OREmitDirList(@"scandir", key, raw, ns2, ee);
            }
            // glob
            {
                int ee = 0, gr = 0;
                NSArray<NSString *> *ns2 = ORListViaGlob(path, &ee, &gr);
                if (gr != 0 && gr != GLOB_NOMATCH) OREmitDirList(@"glob", key, raw, nil, ee ? ee : gr);
                else OREmitDirList(@"glob", key, raw, ns2 ?: @[], ee);
            }
#ifdef OR_HAVE_FTS
            // fts
            {
                int ee = 0, total = 0;
                NSArray<NSString *> *ns2 = ORListViaFTS(path, &ee, &total);
                if (!ns2) OREmitDirList(@"fts", key, raw, nil, ee);
                else {
                    NSMutableDictionary *ex = [ORListExtra(ns2, 200) mutableCopy];
                    ex[@"total"] = @(total);
                    OREmit([NSString stringWithFormat:@"DIR|fts|%@", key], @"dir", @"fts", raw, total, 0,
                           [NSString stringWithFormat:@"total=%d,d=%@", total, ex[@"d"]], ex, YES);
                }
            }
#endif
            // getattrlistbulk
            {
                int ee = 0;
                int n = ORCountBulk(path, &ee);
                OREmit([NSString stringWithFormat:@"DIR|bulk|%@", key], @"dir", @"getattrlistbulk", raw, n, ee, n >= 0 ? [NSString stringWithFormat:@"n=%d", n] : @"fail", nil, YES);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mount table probes
// ---------------------------------------------------------------------------
static void ORSuiteMNT(void) {
    // getfsstat count
    errno = 0;
    int need = getfsstat(NULL, 0, MNT_NOWAIT);
    int e = errno;
    OREmit(@"MNT|getfsstat.count", @"mnt", @"getfsstat(NULL,0)", @"-", need, e, [NSString stringWithFormat:@"n=%d", need], nil, YES);

    struct statfs buf[64]; memset(buf, 0, sizeof buf);
    errno = 0;
    int n = getfsstat(buf, (int)sizeof buf, MNT_NOWAIT);
    e = errno;
    if (n > 0) {
        NSMutableArray<NSString *> *entries = [NSMutableArray array];
        int lim = n < 64 ? n : 64;
        for (int i = 0; i < lim; i++) {
            [entries addObject:[NSString stringWithFormat:@"%s|%s|%x", buf[i].f_mntonname, buf[i].f_fstypename, (unsigned)buf[i].f_flags]];
        }
        NSArray<NSString *> *sorted = [entries sortedArrayUsingSelector:@selector(compare:)];
        OREmit(@"MNT|getfsstat.list", @"mnt", @"getfsstat", @"-", n, 0,
               [NSString stringWithFormat:@"n=%d,d=%@", n, ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"]))],
               @{@"entries": sorted}, YES);
    } else {
        OREmit(@"MNT|getfsstat.list", @"mnt", @"getfsstat", @"-", n, e, @"fail", nil, YES);
    }

    // getmntinfo
    struct statfs *mnt = NULL;
    errno = 0;
    int mn = getmntinfo(&mnt, MNT_NOWAIT);
    e = errno;
    if (mn > 0 && mnt) {
        NSMutableArray<NSString *> *entries = [NSMutableArray array];
        for (int i = 0; i < mn; i++) {
            [entries addObject:[NSString stringWithFormat:@"%s|%s|%x", mnt[i].f_mntonname, mnt[i].f_fstypename, (unsigned)mnt[i].f_flags]];
        }
        NSArray<NSString *> *sorted = [entries sortedArrayUsingSelector:@selector(compare:)];
        OREmit(@"MNT|getmntinfo", @"mnt", @"getmntinfo", @"-", mn, 0,
               [NSString stringWithFormat:@"n=%d,d=%@", mn, ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"]))],
               @{@"entries": sorted}, YES);
    } else {
        OREmit(@"MNT|getmntinfo", @"mnt", @"getmntinfo", @"-", mn, e, @"fail", nil, YES);
    }

    // per-path statfs/statvfs detail
    NSArray<NSString *> *paths = @[@"/", @"/var", @"/private/var", @"/tmp", @"/usr", NSHomeDirectory(), NSTemporaryDirectory()];
    for (NSString *p in paths) {
        @autoreleasepool {
            NSString *key = ORNormPath(p);
            struct statfs sfs; memset(&sfs, 0, sizeof sfs); errno = 0;
            int r = statfs(p.UTF8String, &sfs); int ee = errno;
            NSString *val = (r == 0) ? [NSString stringWithFormat:@"type=%s,flags=%x,bsize=%u,blocks=%llu,bfree=%llu,bavail=%llu",
                                                       sfs.f_fstypename, (unsigned)sfs.f_flags, (unsigned)sfs.f_bsize, (unsigned long long)sfs.f_blocks,
                                                       (unsigned long long)sfs.f_bfree, (unsigned long long)sfs.f_bavail] : @"fail";
            // blocks/bfree vary per device; strip them from the compared val, keep in ext
            NSString *cmp = (r == 0) ? [NSString stringWithFormat:@"type=%s,flags=%x,bsize=%u", sfs.f_fstypename, (unsigned)sfs.f_flags, (unsigned)sfs.f_bsize] : @"fail";
            OREmit([NSString stringWithFormat:@"MNT|statfs|%@", key], @"mnt", @"statfs", p, r, r == 0 ? 0 : ee, cmp, r == 0 ? @{@"raw": val} : nil, YES);
#ifdef OR_HAVE_STATVFS
            struct statvfs sv; memset(&sv, 0, sizeof sv); errno = 0;
            int r2 = statvfs(p.UTF8String, &sv); ee = errno;
            NSString *cmp2 = (r2 == 0) ? [NSString stringWithFormat:@"flag=%lx,bsize=%lu,frsize=%lu", (unsigned long)sv.f_flag, (unsigned long)sv.f_bsize, (unsigned long)sv.f_frsize] : @"fail";
            OREmit([NSString stringWithFormat:@"MNT|statvfs|%@", key], @"mnt", @"statvfs", p, r2, r2 == 0 ? 0 : ee, cmp2, nil, YES);
#endif
        }
    }
}

void ORRunFSSuites(void) {
    @try { ORSuiteFS(); } @catch (NSException *ex) { OREmit(@"ERR|fs", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteDIR(); } @catch (NSException *ex) { OREmit(@"ERR|dir", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteMNT(); } @catch (NSException *ex) { OREmit(@"ERR|mnt", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
}
