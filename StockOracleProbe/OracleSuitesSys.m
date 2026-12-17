// OracleSuitesSys.m - INFO (direct API wrappers) + SYSCTL / KERN_PROC / KERN_PROCARGS2 probes.
#import "OracleCore.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <mach-o/dyld.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <crt_externs.h>

static void SREmit(NSString *cid, NSString *cls, NSString *api, id input,
                   long long ret, int err, NSString *val, NSDictionary *ext, BOOL strict) {
    [[Oracle shared] emit:cid cls:cls api:api in:input ret:ret err:err val:val ext:ext strict:strict];
}

static NSString *SRStr(const char *s) {
    if (!s) return @"(null)";
    NSString *r = [NSString stringWithUTF8String:s];
    return r ?: @"(nonutf8)";
}

static void SRInfoVal(NSString *key, NSString *val, BOOL strict) {
    SREmit([NSString stringWithFormat:@"INFO|%@", key], @"info", @"info", key, 0, 0, val ?: @"(nil)", nil, strict);
}

// ---------------------------------------------------------------------------
// INFO - direct API answers (vs raw sysctl in the SYSCTL suite = coherence)
// ---------------------------------------------------------------------------
void ORSuiteINFO(void) {
    UIDevice *dev = UIDevice.currentDevice;
    SRInfoVal(@"UIDevice.model", dev.model, YES);
    SRInfoVal(@"UIDevice.localizedModel", dev.localizedModel, YES);
    SRInfoVal(@"UIDevice.systemName", dev.systemName, YES);
    SRInfoVal(@"UIDevice.systemVersion", dev.systemVersion, YES);
    SRInfoVal(@"UIDevice.name", dev.name, NO);
    SRInfoVal(@"UIDevice.userInterfaceIdiom", [NSString stringWithFormat:@"%ld", (long)dev.userInterfaceIdiom], YES);

    struct utsname u; memset(&u, 0, sizeof u);
    int r = uname(&u);
    if (r == 0) {
        SRInfoVal(@"uname.sysname", SRStr(u.sysname), YES);
        SRInfoVal(@"uname.release", SRStr(u.release), YES);
        SRInfoVal(@"uname.version", SRStr(u.version), YES);
        SRInfoVal(@"uname.machine", SRStr(u.machine), YES);
        SRInfoVal(@"uname.nodename", SRStr(u.nodename), NO);
    } else {
        SRInfoVal(@"uname.error", [NSString stringWithFormat:@"errno=%d", errno], NO);
    }

    UIScreen *sc = UIScreen.mainScreen;
    SRInfoVal(@"screen.bounds", NSStringFromCGRect(sc.bounds), YES);
    SRInfoVal(@"screen.scale", [NSString stringWithFormat:@"%.2f", sc.scale], YES);
    SRInfoVal(@"screen.nativeBounds", NSStringFromCGRect(sc.nativeBounds), YES);
    SRInfoVal(@"screen.nativeScale", [NSString stringWithFormat:@"%.2f", sc.nativeScale], YES);
    SRInfoVal(@"screen.maxFPS", [NSString stringWithFormat:@"%ld", (long)sc.maximumFramesPerSecond], YES);

    NSProcessInfo *pi = NSProcessInfo.processInfo;
    SRInfoVal(@"proc.osVersionString", pi.operatingSystemVersionString, YES);
    SRInfoVal(@"proc.processorCount", [NSString stringWithFormat:@"%lu", (unsigned long)pi.processorCount], YES);
    SRInfoVal(@"proc.activeProcessorCount", [NSString stringWithFormat:@"%lu", (unsigned long)pi.activeProcessorCount], YES);
    SRInfoVal(@"proc.physicalMemory", [NSString stringWithFormat:@"%llu", pi.physicalMemory], YES);
    SRInfoVal(@"proc.thermalState", [NSString stringWithFormat:@"%ld", (long)pi.thermalState], NO);
    SRInfoVal(@"proc.lowPower", pi.lowPowerModeEnabled ? @"1" : @"0", NO);
    SRInfoVal(@"proc.systemUptime", [NSString stringWithFormat:@"%.0f", pi.systemUptime], NO);
    SRInfoVal(@"proc.processName", pi.processName, YES);
    SRInfoVal(@"proc.globallyUniqueString.len", [NSString stringWithFormat:@"%lu", (unsigned long)pi.globallyUniqueString.length], YES);

    NSLocale *loc = NSLocale.currentLocale;
    SRInfoVal(@"locale.identifier", loc.localeIdentifier, YES);
    SRInfoVal(@"locale.languageCode", [loc objectForKey:NSLocaleLanguageCode] ?: @"?", YES);
    SRInfoVal(@"locale.countryCode", [loc objectForKey:NSLocaleCountryCode] ?: @"?", YES);
    NSArray<NSString *> *pl = NSLocale.preferredLanguages;
    for (NSUInteger i = 0; i < pl.count && i < 3; i++) SRInfoVal([NSString stringWithFormat:@"locale.preferred%lu", (unsigned long)i], pl[i], YES);

    SRInfoVal(@"tz.local", NSTimeZone.localTimeZone.name, YES);
    SRInfoVal(@"tz.system", NSTimeZone.systemTimeZone.name, YES);

    NSBundle *mb = NSBundle.mainBundle;
    SRInfoVal(@"bundle.identifier", mb.bundleIdentifier ?: @"?", YES);
    SRInfoVal(@"bundle.shortVersion", [mb objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"?", YES);
    SRInfoVal(@"bundle.executable", mb.executablePath ? ORNormPath(mb.executablePath) : @"?", YES);
    SRInfoVal(@"bundle.bundlePath", ORNormPath(mb.bundlePath ?: @""), YES);
    SRInfoVal(@"bundle.infoKeys", [NSString stringWithFormat:@"%lu", (unsigned long)mb.infoDictionary.count], NO);

    // path APIs: normalize UUID components so different installs are comparable
    SRInfoVal(@"path.home", ORNormPath(NSHomeDirectory()), YES);
    SRInfoVal(@"path.tmp", ORNormPath(NSTemporaryDirectory()), YES);
    SRInfoVal(@"path.documents", ORNormPath([NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: @""), YES);
    char cbuf[1024];
    size_t cl = confstr(_CS_DARWIN_USER_TEMP_DIR, cbuf, sizeof cbuf);
    SRInfoVal(@"path.confstrTmp", cl > 0 ? ORNormPath(SRStr(cbuf)) : [NSString stringWithFormat:@"err=%d", errno], YES);
    const char *ehome = getenv("HOME"); SRInfoVal(@"path.envHOME", ORNormPath(SRStr(ehome)), YES);
    const char *etmp = getenv("TMPDIR"); SRInfoVal(@"path.envTMPDIR", ORNormPath(SRStr(etmp)), YES);
    const char *efx = getenv("CFFIXED_USER_HOME"); SRInfoVal(@"path.envCFFIXED", ORNormPath(SRStr(efx)), YES);
    char ep[4096]; uint32_t eps = sizeof ep;
    if (_NSGetExecutablePath(ep, &eps) == 0) SRInfoVal(@"path.execPath", ORNormPath(SRStr(ep)), YES);
    SRInfoVal(@"ids.uid", [NSString stringWithFormat:@"%u", getuid()], YES);
    SRInfoVal(@"ids.euid", [NSString stringWithFormat:@"%u", geteuid()], YES);
    SRInfoVal(@"ids.gid", [NSString stringWithFormat:@"%u", getgid()], YES);
    SRInfoVal(@"ids.egid", [NSString stringWithFormat:@"%u", getegid()], YES);
    SRInfoVal(@"ids.ppid", [NSString stringWithFormat:@"%d", getppid()], YES);
    SRInfoVal(@"ids.pidIsSelf", [NSString stringWithFormat:@"%d", getpid() > 0 ? 1 : 0], YES);
    SRInfoVal(@"ns.userName", NSUserName(), YES);
    SRInfoVal(@"ns.fullUserName", NSFullUserName(), NO);
    SRInfoVal(@"ns.hostName", pi.hostName ?: @"?", NO);
    SRInfoVal(@"ns.getprogname", SRStr(getprogname()), YES);
}

// ---------------------------------------------------------------------------
// SYSCTL
// ---------------------------------------------------------------------------
typedef struct { const char *name; int kind; int strict; } ORSysctlItem;

static NSString *ORSysctlFormat(const char *buf, size_t len, int kind, NSDictionary **extOut) {
    if (kind == 0) {
        return [NSString stringWithFormat:@"s:%s", buf];
    } else if (kind == 1 && len >= 4) {
        uint32_t v; memcpy(&v, buf, 4);
        return [NSString stringWithFormat:@"u32:%u", v];
    } else if (kind == 2 && len >= 8) {
        uint64_t v; memcpy(&v, buf, 8);
        return [NSString stringWithFormat:@"u64:%llu", (unsigned long long)v];
    }
    NSMutableString *h = [NSMutableString string];
    for (size_t i = 0; i < len && i < 64; i++) [h appendFormat:@"%02x", (unsigned char)buf[i]];
    return [NSString stringWithFormat:@"hlen=%zu,hex=%@", len, h];
}

static const ORSysctlItem kSysItems[] = {
    {"hw.model", 0, 1}, {"hw.machine", 0, 1}, {"hw.target", 0, 1}, {"hw.product", 0, 1}, {"hw.platform", 0, 1},
    {"kern.osversion", 0, 1}, {"kern.osproductversion", 0, 1}, {"kern.ostype", 0, 1}, {"kern.osrelease", 0, 1},
    {"kern.version", 0, 1}, {"kern.bootargs", 0, 1}, {"kern.secure_kernel", 1, 1},
    {"security.mac.amfi.developer_mode_status", 1, 1}, {"kern.osvariant_status", 1, 1},
    {"kern.hostname", 0, 0}, {"kern.bootsessionuuid", 0, 0}, {"kern.boottime", 3, 0},
    {"hw.ncpu", 1, 1}, {"hw.physicalcpu", 1, 1}, {"hw.logicalcpu", 1, 1}, {"hw.cputype", 1, 1},
    {"hw.cpusubtype", 1, 1}, {"hw.cpufamily", 1, 1}, {"hw.pagesize", 1, 1}, {"hw.l1icachesize", 1, 1},
    {"hw.l1dcachesize", 1, 1}, {"hw.l2cachesize", 1, 1}, {"hw.tbfrequency", 2, 1}, {"hw.memsize", 2, 1},
    {"vm.pagesize", 1, 1},
    {NULL, 0, 0}
};

void ORSuiteSYSCTL(void) {
    for (int i = 0; kSysItems[i].name; i++) {
        const char *name = kSysItems[i].name;
        int kind = kSysItems[i].kind;
        BOOL strict = kSysItems[i].strict ? YES : NO;
        @autoreleasepool {
            // wrapper 1: sysctlbyname
            char buf[2048]; memset(buf, 0, sizeof buf);
            size_t len = sizeof buf;
            errno = 0;
            int r = sysctlbyname(name, buf, &len, NULL, 0);
            int e = errno;
            NSString *cid = [NSString stringWithFormat:@"SYS|byname|%s", name];
            if (r != 0) {
                SREmit(cid, @"sysctl", @"sysctlbyname", SRStr(name), r, e, @"fail", nil, strict);
            } else {
                SREmit(cid, @"sysctl", @"sysctlbyname", SRStr(name), 0, 0, ORSysctlFormat(buf, len, kind, NULL), @{@"len": @(len)}, strict);
            }
            // wrapper 2: sysctlnametomib + sysctl
            int mib[8]; memset(mib, 0, sizeof mib);
            size_t ml = sizeof(mib) / sizeof(mib[0]);
            errno = 0;
            int n2m = sysctlnametomib(name, mib, &ml);
            int e2 = errno;
            NSString *cid2 = [NSString stringWithFormat:@"SYS|mib|%s", name];
            if (n2m != 0) {
                SREmit(cid2, @"sysctl", @"sysctlnametomib", SRStr(name), n2m, e2, @"fail", nil, strict);
            } else {
                memset(buf, 0, sizeof buf); len = sizeof buf; errno = 0;
                int r2 = sysctl(mib, (u_int)ml, buf, &len, NULL, 0);
                int e3 = errno;
                if (r2 != 0) SREmit(cid2, @"sysctl", @"sysctl(mib)", SRStr(name), r2, e3, @"fail", nil, strict);
                else SREmit(cid2, @"sysctl", @"sysctl(mib)", SRStr(name), 0, 0, ORSysctlFormat(buf, len, kind, NULL), @{@"len": @(len)}, strict);
            }
        }
    }

    // ---- KERN_PROC_ALL ----
    {
        int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
        size_t sz = 0; errno = 0;
        int r = sysctl(mib, 4, NULL, &sz, NULL, 0);
        int e = errno;
        if (r != 0) {
            SREmit(@"SYS|kern.proc.all|size", @"procargs", @"sysctl(KERN_PROC_ALL,size)", @"-", r, e, @"fail", nil, NO);
        } else {
            size_t cap = sz + 4096;
            void *buf = malloc(cap);
            size_t sz2 = cap; memset(buf, 0, cap); errno = 0;
            int r2 = sysctl(mib, 4, buf, &sz2, NULL, 0);
            int e2 = errno;
            if (r2 != 0 || !buf) {
                SREmit(@"SYS|kern.proc.all|size", @"procargs", @"sysctl(KERN_PROC_ALL,size)", @"-", r2, e2, @"fail", nil, NO);
            } else {
                size_t ksz = sizeof(struct kinfo_proc);
                size_t cnt = ksz ? sz2 / ksz : 0;
                NSMutableArray<NSString *> *names = [NSMutableArray array];
                for (size_t i = 0; i < cnt; i++) {
                    struct kinfo_proc *kp = (struct kinfo_proc *)((char *)buf + i * ksz);
                    NSString *nm = SRStr(kp->kp_proc.p_comm);
                    if (nm.length) [names addObject:nm];
                }
                NSArray<NSString *> *sorted = [names sortedArrayUsingSelector:@selector(compare:)];
                NSMutableArray<NSString *> *susp = [NSMutableArray array];
                NSArray<NSString *> *marks = @[@"sshd", @"dropbear", @"frida", @"sileo", @"cydia", @"filza", @"newterm",
                                               @"sandy", @"jailbreak", @"unc0ver", @"dopamine", @"palera1n", @"trollstore",
                                               @"opainject", @"crane", @"xxtouch", @"ngserviced", @"shadow"];
                for (NSString *nm in sorted) {
                    NSString *lo = nm.lowercaseString;
                    for (NSString *m in marks) if ([lo containsString:m]) { [susp addObject:nm]; break; }
                }
                SREmit(@"SYS|kern.proc.all|list", @"procargs", @"sysctl(KERN_PROC_ALL)", @"-", (long long)cnt, 0,
                       [NSString stringWithFormat:@"n=%zu,d=%@", cnt, ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"]))],
                       @{@"names": sorted.count > 400 ? [sorted subarrayWithRange:NSMakeRange(0, 400)] : sorted}, NO);
                SREmit(@"SYS|kern.proc.all|suspicious", @"procargs", @"sysctl(KERN_PROC_ALL)", @"-", (long long)susp.count, 0,
                       susp.count ? [susp componentsJoinedByString:@","] : @"none", nil, YES);
            }
            if (buf) free(buf);
        }
    }

    // ---- KERN_PROC_PID self ----
    {
        int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
        struct kinfo_proc kp; memset(&kp, 0, sizeof kp);
        size_t sz = sizeof kp; errno = 0;
        int r = sysctl(mib, 4, &kp, &sz, NULL, 0);
        int e = errno;
        if (r != 0) {
            SREmit(@"SYS|kern.proc.pid.self", @"procargs", @"sysctl(KERN_PROC_PID)", @"self", r, e, @"fail", nil, YES);
        } else {
            NSString *val = [NSString stringWithFormat:@"flag=%x,stat=%d,comm=%s", kp.kp_proc.p_flag, kp.kp_proc.p_stat, kp.kp_proc.p_comm];
            SREmit(@"SYS|kern.proc.pid.self", @"procargs", @"sysctl(KERN_PROC_PID)", @"self", 0, 0, val, @{@"p_flag": @(kp.kp_proc.p_flag)}, YES);
        }
    }

    // ---- KERN_PROCARGS2 self ----
    {
        int mib[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
        size_t cap = 65536;
        char *buf = (char *)malloc(cap);
        if (buf) {
            memset(buf, 0, cap);
            size_t len = cap; errno = 0;
            int r = sysctl(mib, 3, buf, &len, NULL, 0);
            int e = errno;
            if (r != 0 || len < 4) {
                SREmit(@"SYS|procargs2", @"procargs", @"sysctl(KERN_PROCARGS2)", @"self", r, e, @"fail", nil, YES);
            } else {
                int argc = 0; memcpy(&argc, buf, 4);
                char *p = buf + 4; char *end = buf + len;
                while (p < end && *p) p++;
                while (p < end && *p == 0) p++;
                NSMutableArray<NSString *> *argv = [NSMutableArray array];
                for (int i = 0; i < argc && i < 32 && p < end; i++) {
                    while (p < end && *p == 0) p++;
                    if (p >= end) break;
                    NSString *s = [NSString stringWithUTF8String:p];
                    [argv addObject:ORNormPath(s ?: @"?")];
                    while (p < end && *p) p++;
                }
                NSMutableArray<NSString *> *envKeys = [NSMutableArray array];
                NSMutableArray<NSString *> *envSusp = [NSMutableArray array];
                while (p < end) {
                    while (p < end && *p == 0) p++;
                    if (p >= end) break;
                    const char *s = p;
                    const char *eq = strchr(s, '=');
                    NSString *key = eq ? [[NSString alloc] initWithBytes:s length:(NSUInteger)(eq - s) encoding:NSUTF8StringEncoding] : SRStr(s);
                    if (!key) key = @"?";
                    [envKeys addObject:key];
                    if ([key hasPrefix:@"DYLD_"] || [key hasPrefix:@"JB_"] || [key hasPrefix:@"PHANTOM_"] ||
                        [key hasPrefix:@"CRANE_"] || [key isEqualToString:@"_MSSafeMode"]) [envSusp addObject:key];
                    p += strlen(p);
                }
                NSArray<NSString *> *sortedEnv = [envKeys sortedArrayUsingSelector:@selector(compare:)];
                NSString *val = [NSString stringWithFormat:@"argc=%d,argvN=%lu,envN=%lu,envD=%@,susp=%lu",
                                   argc, (unsigned long)argv.count, (unsigned long)sortedEnv.count,
                                   ORHex64(ORFNV1a([sortedEnv componentsJoinedByString:@"\n"])), (unsigned long)envSusp.count];
                SREmit(@"SYS|procargs2", @"procargs", @"sysctl(KERN_PROCARGS2)", @"self", r, 0, val,
                       @{@"argv": argv, @"envKeys": sortedEnv.count > 150 ? [sortedEnv subarrayWithRange:NSMakeRange(0, 150)] : sortedEnv,
                         @"envSuspicious": envSusp}, YES);
            }
            free(buf);
        }
    }
}

void ORRunSysSuites(void) {
    @try { ORSuiteINFO(); } @catch (NSException *ex) { SREmit(@"ERR|info", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteSYSCTL(); } @catch (NSException *ex) { SREmit(@"ERR|sysctl", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
}
