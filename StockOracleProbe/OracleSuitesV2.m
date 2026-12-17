// OracleSuitesV2.m - second wave of jailbreak oracles:
//   TRAP    honeypot files / symlink / self-set env vars (catches substring hiders)
//   JBSYM   dlsym(RTLD_DEFAULT, ...) over jailbreak bypass-tool symbols + controls
//   DLOPEN  dlopen() attempts on jailbreak libraries
//   RAWSVC  raw `svc #0x80` syscalls compiled into the probe (bypass libc hooks)
//   SEC2    SecCode/StaticCode self-validation, csops cdhash (exact 20 bytes), extra entitlements
//   MIXED   gethostname, isatty, os_proc_available_memory, MGCopyAnswer values, SCDynamicStoreCopyProxies, sandbox_check extras
//   OBJC2   objc_copyClassNamesForImage + _dyld_for_each_objc_class (run LAST; dyld private API)
#import "OracleCore.h"
#import "OracleSuites.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CoreFoundation/CoreFoundation.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <unistd.h>
#import <fcntl.h>
#import <dirent.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <stdint.h>
#import <stdbool.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
#ifndef SANDBOX_CHECK_NO_REPORT
#define SANDBOX_CHECK_NO_REPORT 0x0001
#endif

static void V2E(NSString *cid, NSString *cls, NSString *api, id input, long long ret, int err,
                NSString *val, NSDictionary *extra, BOOL strict) {
    [[Oracle shared] emit:cid cls:cls api:api in:input ret:ret err:err val:val ext:extra strict:strict];
}

static NSString *V2Str(const char *s) {
    if (!s) return @"(null)";
    NSString *r = [NSString stringWithUTF8String:s];
    return r ?: @"(nonutf8)";
}

static NSString *V2Hex(const unsigned char *b, int n) {
    NSMutableString *h = [NSMutableString string];
    for (int i = 0; i < n; i++) [h appendFormat:@"%02x", b[i]];
    return h;
}

// ===========================================================================
// TRAP - honeypot files / symlink / self-set env vars
// ===========================================================================
void ORSuiteTRAP(void) {
    NSString *tmp = NSTemporaryDirectory();
    if (!tmp.length) return;
    NSArray<NSString *> *names = @[@"trap-Cydia.app", @"trap-Sileo.app", @"trap-libsubstrate.dylib",
        @"trap-libellekit.dylib", @"trap-com.phantom.txt", @"trap-Shadow.txt", @"trap-shadow.txt",
        @"trap-ElleKit.txt", @"trap-frida.txt", @"trap-Crane.txt", @"trap-.jbroot", @"trap-Phantom.log",
        @"trap-jailbreak.txt", @"trap-unc0ver", @"trap-Dopamine", @"trap-Palera1n", @"trap-TweakInject.txt",
        @"trap-ABPattern", @"trap-control-ok.txt"];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *made = [NSMutableArray array];
    NSData *tiny = [@"x" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *n in names) {
        NSString *p = [tmp stringByAppendingPathComponent:n];
        BOOL ok = [tiny writeToFile:p atomically:NO];
        if (ok) [made addObject:p];
        V2E([NSString stringWithFormat:@"TRAP|write|%@", n], @"trap", @"writeToFile", p, ok ? 1 : 0, 0, ok ? @"ok" : @"fail", nil, YES);
    }
    for (NSString *p in made) {
        @autoreleasepool {
            NSString *n = p.lastPathComponent;
            struct stat st; memset(&st, 0, sizeof st); errno = 0;
            int r = lstat(p.UTF8String, &st); int e = errno;
            V2E([NSString stringWithFormat:@"TRAP|lstat|%@", n], @"trap", @"lstat", p, r, r == 0 ? 0 : e, r == 0 ? @"exists" : @"hidden", nil, YES);
            errno = 0; r = access(p.UTF8String, F_OK); e = errno;
            V2E([NSString stringWithFormat:@"TRAP|access|%@", n], @"trap", @"access", p, r, r == 0 ? 0 : e, r == 0 ? @"ok" : @"hidden", nil, YES);
            errno = 0; FILE *f = fopen(p.UTF8String, "r"); e = errno; if (f) fclose(f);
            V2E([NSString stringWithFormat:@"TRAP|fopen|%@", n], @"trap", @"fopen", p, f ? 0 : -1, f ? 0 : e, f ? @"ok" : @"hidden", nil, YES);
            BOOL ex = [fm fileExistsAtPath:p];
            V2E([NSString stringWithFormat:@"TRAP|fmExists|%@", n], @"trap", @"NSFileManager.fileExists", p, ex ? 1 : 0, 0, ex ? @"ok" : @"hidden", nil, YES);
        }
    }
    {
        NSMutableArray<NSString *> *seen = [NSMutableArray array];
        DIR *dp = opendir(tmp.UTF8String);
        if (dp) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                NSString *s = [NSString stringWithUTF8String:de->d_name];
                if (s && [s hasPrefix:@"trap-"]) [seen addObject:s];
            }
            closedir(dp);
        }
        NSArray<NSString *> *sorted = [seen sortedArrayUsingSelector:@selector(compare:)];
        NSArray<NSString *> *shown = sorted.count > 80 ? [sorted subarrayWithRange:NSMakeRange(0, 80)] : sorted;
        V2E(@"TRAP|list", @"trap", @"opendir(tmp)", tmp, (long long)sorted.count, 0,
            [NSString stringWithFormat:@"n=%lu", (unsigned long)sorted.count], @{@"names": shown}, YES);
    }
    // symlink honeypot
    {
        NSString *ctl = [tmp stringByAppendingPathComponent:@"trap-control-ok.txt"];
        NSString *lnk = [tmp stringByAppendingPathComponent:@"trap-link-Cydia.app"];
        unlink(lnk.UTF8String);
        if (symlink(ctl.UTF8String, lnk.UTF8String) == 0) {
            struct stat st; memset(&st, 0, sizeof st); errno = 0;
            int r = lstat(lnk.UTF8String, &st); int e = errno;
            V2E(@"TRAP|symlink|exists", @"trap", @"lstat(symlink)", lnk, r, r == 0 ? 0 : e, r == 0 ? @"exists" : @"hidden", nil, YES);
            char b[256]; memset(b, 0, sizeof b); errno = 0;
            ssize_t n = readlink(lnk.UTF8String, b, sizeof b - 1); e = errno;
            V2E(@"TRAP|symlink|readlink", @"trap", @"readlink(symlink)", lnk, (long long)n, n >= 0 ? 0 : e, n >= 0 ? @"ok" : @"hidden", nil, YES);
            unlink(lnk.UTF8String);
        }
    }
    for (NSString *p in made) unlink(p.UTF8String);
    // after unlink: must be gone
    {
        NSString *gone = [tmp stringByAppendingPathComponent:@"trap-gone-check.txt"];
        [tiny writeToFile:gone atomically:NO];
        unlink(gone.UTF8String);
        errno = 0; int r = access(gone.UTF8String, F_OK); int e = errno;
        V2E(@"TRAP|afterUnlink", @"trap", @"access(unlinked)", gone, r, r == 0 ? 0 : e, r == 0 ? @"still-visible" : @"gone", nil, YES);
    }
    // self-set environment traps: detector sets a scary env var and reads it back
    NSArray<NSString *> *ek = @[@"DYLD_INSERT_LIBRARIES", @"DYLD_LIBRARY_PATH", @"_MSSafeMode", @"JB_ROOT_PATH",
                                @"JB_TWEAKLOADER_PATH", @"PHANTOM_CONTAINER_IDENTIFIER"];
    for (NSString *k in ek) {
        @autoreleasepool {
            setenv(k.UTF8String, "trapval", 1);
            const char *v = getenv(k.UTF8String);
            BOOL ok = (v && strcmp(v, "trapval") == 0);
            V2E([NSString stringWithFormat:@"TRAP|env|%@", k], @"trap", @"setenv+getenv", k, ok ? 1 : 0, 0, ok ? @"ok" : @"hidden", nil, YES);
            unsetenv(k.UTF8String);
        }
    }
}

// ===========================================================================
// JBSYM - dlsym(RTLD_DEFAULT, ...) jailbreak symbols + controls
// ===========================================================================
void ORSuiteJBSYM(void) {
    const char *syms[] = {
        "MSHookFunction", "MSHookMessageEx", "MSFindSymbol", "MSGetImageByName", "MSHookIvar", "MSDebug",
        "MSHookMemory", "libSandy_applyProfile", "libSandy_applyProfileWithTarget",
        // controls: every one of these resolves on stock iOS
        "system", "posix_spawn", "dlopen", "dlsym", "fork", "getenv", "syscall", "ptrace", "_dyld_get_image_name", NULL
    };
    for (int i = 0; syms[i]; i++) {
        @autoreleasepool {
            void *a = dlsym(RTLD_DEFAULT, syms[i]);
            V2E([NSString stringWithFormat:@"JBSYM|%s", syms[i]], @"hook", @"dlsym(RTLD_DEFAULT)", V2Str(syms[i]),
                a ? 1 : 0, 0, a ? @"found" : @"absent", nil, YES);
        }
    }
}

// ===========================================================================
// DLOPEN - dlopen() attempts on jailbreak libraries
// ===========================================================================
void ORSuiteDLOPEN(void) {
    const char *libs[] = {
        "/usr/lib/libsubstrate.dylib", "/var/jb/usr/lib/libsubstrate.dylib",
        "/usr/lib/libellekit.dylib", "/var/jb/usr/lib/libellekit.dylib",
        "/usr/lib/libhooker.dylib", "/var/jb/usr/lib/libhooker.dylib",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries/Phantom.dylib",
        "/var/jb/Library/MobileSubstrate/DynamicLibraries/Phantom.dylib",
        "/usr/lib/libcrane.dylib", "/var/jb/usr/lib/libcrane.dylib",
        "/usr/lib/libblackjack.dylib", "/var/jb/usr/lib/libblackjack.dylib",
        "/usr/lib/libjailbreak.dylib", "/var/jb/usr/lib/libjailbreak.dylib", NULL
    };
    for (int i = 0; libs[i]; i++) {
        @autoreleasepool {
            errno = 0;
            void *h = dlopen(libs[i], RTLD_LAZY);
            int e = errno;
            V2E([NSString stringWithFormat:@"HOOK|dlopen|%s", libs[i]], @"hook", @"dlopen", V2Str(libs[i]),
                h ? 1 : 0, h ? 0 : e, h ? @"opened" : @"fail", nil, YES);
            if (h) dlclose(h);
        }
    }
}

// ===========================================================================
// RAWSVC - raw `svc #0x80` syscalls compiled into the probe (no libc wrapper)
// Returns >= 0 on success, -errno on error.
// ===========================================================================
static inline long V2Svc3(long n, long a0, long a1, long a2) {
    register long x0 __asm("x0") = a0;
    register long x1 __asm("x1") = a1;
    register long x2 __asm("x2") = a2;
    register long x16 __asm("x16") = n;
    __asm volatile("svc #0x80\n\tb.cc 1f\n\tneg x0, x0\n1:\n\t"
                   : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "memory", "cc");
    return x0;
}

static inline long V2Svc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x0 __asm("x0") = a0;
    register long x1 __asm("x1") = a1;
    register long x2 __asm("x2") = a2;
    register long x3 __asm("x3") = a3;
    register long x4 __asm("x4") = a4;
    register long x5 __asm("x5") = a5;
    register long x16 __asm("x16") = n;
    __asm volatile("svc #0x80\n\tb.cc 1f\n\tneg x0, x0\n1:\n\t"
                   : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16) : "memory", "cc");
    return x0;
}

static void V2RawEmit(NSString *tag, long r) {
    int e = r < 0 ? (int)(-r) : 0;
    V2E([NSString stringWithFormat:@"RAWSVC|%@", tag], @"rawsvc", @"svc #0x80", tag, r >= 0 ? 0 : -1, e,
        r >= 0 ? @"ok" : @"fail", @{@"r": @(r)}, YES);
}

void ORSuiteRAWSVC(void) {
    // getpid (20)
    {
        long r = V2Svc3(20, 0, 0, 0);
        V2E(@"RAWSVC|getpid", @"rawsvc", @"svc #0x80 getpid", @"-", r > 0 ? 0 : -1, r > 0 ? 0 : (int)(-r), r > 0 ? @"ok" : @"fail", nil, YES);
    }
    // access (33)
    {
        long r = V2Svc3(33, (long)(uintptr_t)"/var/jb", 0, 0);
        V2RawEmit(@"access|/var/jb", r);
        r = V2Svc3(33, (long)(uintptr_t)"/etc/hosts", 0, 0);
        V2RawEmit(@"access|/etc/hosts", r);
    }
    // open (5)
    {
        long r = V2Svc3(5, (long)(uintptr_t)"/var/jb", O_RDONLY, 0);
        if (r >= 0) close((int)r);
        V2RawEmit(@"open|/var/jb", r);
        r = V2Svc3(5, (long)(uintptr_t)"/etc/hosts", O_RDONLY, 0);
        if (r >= 0) close((int)r);
        V2RawEmit(@"open|/etc/hosts", r);
    }
    // lstat (190)
    {
        struct stat st; memset(&st, 0, sizeof st);
        long r = V2Svc3(190, (long)(uintptr_t)"/var/jb", (long)(uintptr_t)&st, 0);
        V2RawEmit(@"lstat|/var/jb", r);
        memset(&st, 0, sizeof st);
        r = V2Svc3(190, (long)(uintptr_t)"/etc/hosts", (long)(uintptr_t)&st, 0);
        V2RawEmit(@"lstat|/etc/hosts", r);
    }
    // statfs (157)
    {
        struct statfs sfs; memset(&sfs, 0, sizeof sfs);
        long r = V2Svc3(157, (long)(uintptr_t)"/var/jb", (long)(uintptr_t)&sfs, 0);
        V2RawEmit(@"statfs|/var/jb", r);
    }
    // sysctlbyname (274) takes user_str_const_t {ptr,len} in (x0,x1):
    //   raw args = (name, namelen, oldp, oldlenp, newp, newlen)
    {
        const char *nm1 = "kern.bootargs";
        char buf[256]; size_t len = sizeof buf; memset(buf, 0, sizeof buf);
        long r = V2Svc6(274, (long)(uintptr_t)nm1, (long)strlen(nm1), (long)(uintptr_t)buf, (long)(uintptr_t)&len, 0, 0);
        V2E(@"RAWSVC|sysctlbyname|kern.bootargs", @"rawsvc", @"svc #0x80 sysctlbyname", @"kern.bootargs",
            r >= 0 ? 0 : -1, r < 0 ? (int)(-r) : 0, r >= 0 ? [NSString stringWithFormat:@"s:%s", buf] : @"fail", nil, YES);
        const char *nm2 = "kern.secure_kernel";
        len = sizeof buf; memset(buf, 0, sizeof buf);
        r = V2Svc6(274, (long)(uintptr_t)nm2, (long)strlen(nm2), (long)(uintptr_t)buf, (long)(uintptr_t)&len, 0, 0);
        NSString *sv = @"fail";
        if (r >= 0 && len >= 4) { uint32_t v; memcpy(&v, buf, 4); sv = [NSString stringWithFormat:@"u32:%u", v]; }
        V2E(@"RAWSVC|sysctlbyname|kern.secure_kernel", @"rawsvc", @"svc #0x80 sysctlbyname", @"kern.secure_kernel",
            r >= 0 ? 0 : -1, r < 0 ? (int)(-r) : 0, sv, nil, YES);
    }
    // sysctl (202): mib, namelen, oldp, oldlenp, newp, newlen - KERN_PROC_PID self
    {
        int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
        struct kinfo_proc kp; memset(&kp, 0, sizeof kp);
        size_t klen = sizeof kp;
        long r = V2Svc6(202, (long)(uintptr_t)mib, 4, (long)(uintptr_t)&kp, (long)(uintptr_t)&klen, 0, 0);
        NSString *sv = @"fail";
        if (r >= 0 && klen >= sizeof kp) sv = [NSString stringWithFormat:@"flag=%x,comm=%s", kp.kp_proc.p_flag, kp.kp_proc.p_comm];
        V2E(@"RAWSVC|sysctl|KERN_PROC_PID", @"rawsvc", @"svc #0x80 sysctl", @"KERN_PROC_PID", r >= 0 ? 0 : -1, r < 0 ? (int)(-r) : 0, sv, nil, YES);
    }
}

// ===========================================================================
// SEC2 - SecCode / SecStaticCode self-validation, csops cdhash, extra entitlements
// ===========================================================================
void ORSuiteSEC2(void) {
    void *sech = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);

    // extra SecTask entitlement keys
    {
        void *(*taskFromSelf)(CFAllocatorRef) = sech ? (void *(*)(CFAllocatorRef))dlsym(sech, "SecTaskCreateFromSelf") : NULL;
        CFTypeRef (*copyEnt)(void *, CFStringRef, CFErrorRef *) = sech ? (CFTypeRef (*)(void *, CFStringRef, CFErrorRef *))dlsym(sech, "SecTaskCopyValueForEntitlement") : NULL;
        void *task = taskFromSelf ? taskFromSelf(kCFAllocatorDefault) : NULL;
        NSArray<NSString *> *ek = @[@"com.apple.private.security.no-sandbox", @"com.apple.private.security.no-container",
                                    @"com.apple.private.security.container-required", @"com.apple.private.skip-library-validation",
                                    @"com.apple.security.cs.allow-jit", @"com.apple.private.amfi.can-load-cdhash",
                                    @"com.apple.private.tcc.manager", @"com.apple.developer.networking.networkextension"];
        for (NSString *k in ek) {
            CFTypeRef v = (task && copyEnt) ? copyEnt(task, (__bridge CFStringRef)k, NULL) : NULL;
            NSString *val = @"nil";
            if (v) {
                id obj = (__bridge id)v;
                if ([obj isKindOfClass:[NSString class]]) val = [@"s:" stringByAppendingString:(NSString *)obj];
                else if ([obj isKindOfClass:[NSNumber class]]) val = [NSString stringWithFormat:@"n:%@", obj];
                else val = [NSString stringWithFormat:@"t:%@", NSStringFromClass([obj class])];
                CFRelease(v);
            }
            V2E([NSString stringWithFormat:@"SEC2|ent|%@", k], @"sec", @"SecTaskCopyValueForEntitlement", k, v ? 1 : 0, 0, val, nil, YES);
        }
        if (task) CFRelease(task);
    }

    // csops CDHASH with exact 20-byte buffer
    unsigned char cd[20]; memset(cd, 0, 20); errno = 0;
    int cr = csops(getpid(), 5, cd, 20); int ce = errno;
    if (cr == 0) V2E(@"SEC2|csops.cdhash20", @"sec", @"csops(CS_OPS_CDHASH)", @"self", 0, 0, [@"hex=" stringByAppendingString:V2Hex(cd, 20)], nil, YES);
    else V2E(@"SEC2|csops.cdhash20", @"sec", @"csops(CS_OPS_CDHASH)", @"self", cr, ce, @"fail", nil, YES);

    // SecCode APIs
    int32_t (*copySelf)(uint32_t, CFTypeRef *) = sech ? (int32_t (*)(uint32_t, CFTypeRef *))dlsym(sech, "SecCodeCopySelf") : NULL;
    CFTypeRef selfCode = NULL;
    int32_t st = copySelf ? copySelf(0, &selfCode) : -999;
    V2E(@"SEC2|seccode.copySelf", @"sec", @"SecCodeCopySelf", @"self", st, 0, (st == 0 && selfCode) ? @"ok" : @"fail", nil, YES);
    if (selfCode) {
        int32_t (*copyInfo)(CFTypeRef, uint32_t, CFDictionaryRef *) = (int32_t (*)(CFTypeRef, uint32_t, CFDictionaryRef *))dlsym(sech, "SecCodeCopySigningInformation");
        if (copyInfo) {
            CFDictionaryRef d = NULL;
            st = copyInfo(selfCode, 2 /*kSecCSSigningInformation*/, &d);
            if (st == 0 && d) {
                NSDictionary *dd = (__bridge NSDictionary *)d;
                NSArray<NSString *> *ks = [dd.allKeys sortedArrayUsingSelector:@selector(compare:)];
                NSMutableArray<NSString *> *kss = [NSMutableArray array];
                for (id k in ks) [kss addObject:[k description] ?: @"?"];
                V2E(@"SEC2|seccode.info.keys", @"sec", @"SecCodeCopySigningInformation", @"keys", (long long)dd.count, 0,
                    [kss componentsJoinedByString:@","], nil, YES);
                NSArray<NSString *> *pick = @[@"identifier", @"teamid", @"cdhash", @"flags", @"signing-time", @"isAdHocSigned",
                                              @"requirement", @"uniqueKey", @"entitlements"];
                for (NSString *k in pick) {
                    id v = dd[k];
                    NSString *val = @"nil";
                    if ([v isKindOfClass:[NSString class]]) val = [@"s:" stringByAppendingString:(NSString *)v];
                    else if ([v isKindOfClass:[NSNumber class]]) val = [NSString stringWithFormat:@"n:%@", v];
                    else if ([v isKindOfClass:[NSData class]]) {
                        NSData *nd = (NSData *)v;
                        val = [NSString stringWithFormat:@"data:%lu:%@", (unsigned long)nd.length, V2Hex(nd.bytes, (int)(nd.length > 24 ? 24 : nd.length))];
                    } else if (v) val = [NSString stringWithFormat:@"t:%@", NSStringFromClass([v class])];
                    V2E([NSString stringWithFormat:@"SEC2|seccode.info.%@", k], @"sec", @"SecCodeCopySigningInformation", k, v ? 1 : 0, 0, val, nil, YES);
                }
                CFRelease(d);
            } else {
                V2E(@"SEC2|seccode.info.keys", @"sec", @"SecCodeCopySigningInformation", @"keys", st, 0, @"fail", nil, YES);
            }
        }
        int32_t (*checkVal)(CFTypeRef, uint32_t, CFErrorRef *) = (int32_t (*)(CFTypeRef, uint32_t, CFErrorRef *))dlsym(sech, "SecCodeCheckValidity");
        if (checkVal) {
            st = checkVal(selfCode, 0, NULL);
            V2E(@"SEC2|seccode.checkValidity", @"sec", @"SecCodeCheckValidity", @"self", st, 0, st == 0 ? @"valid" : [NSString stringWithFormat:@"st=%d", st], nil, YES);
        }
        CFRelease(selfCode);
    }

    // SecStaticCode on the app bundle
    {
        int32_t (*staticCreate)(CFURLRef, uint32_t, CFTypeRef *) = sech ? (int32_t (*)(CFURLRef, uint32_t, CFTypeRef *))dlsym(sech, "SecStaticCodeCreateWithPath") : NULL;
        CFTypeRef sc = NULL;
        int32_t sst = staticCreate ? staticCreate((__bridge CFURLRef)[NSBundle mainBundle].bundleURL, 0, &sc) : -999;
        V2E(@"SEC2|staticcode.create", @"sec", @"SecStaticCodeCreateWithPath", @"bundle", sst, 0, (sst == 0 && sc) ? @"ok" : @"fail", nil, YES);
        if (sc) {
            int32_t (*staticCheck)(CFTypeRef, uint32_t, CFErrorRef *) = (int32_t (*)(CFTypeRef, uint32_t, CFErrorRef *))dlsym(sech, "SecStaticCodeCheckValidity");
            if (staticCheck) {
                sst = staticCheck(sc, 0, NULL);
                V2E(@"SEC2|staticcode.checkValidity", @"sec", @"SecStaticCodeCheckValidity", @"bundle", sst, 0, sst == 0 ? @"valid" : [NSString stringWithFormat:@"st=%d", sst], nil, YES);
            }
            CFRelease(sc);
        }
    }

    // app store receipt presence
    {
        NSURL *ru = [NSBundle mainBundle].appStoreReceiptURL;
        NSString *val = @"nil-url";
        if (ru) val = [[NSFileManager defaultManager] fileExistsAtPath:ru.path] ? @"file" : @"no-file";
        V2E(@"SEC2|receipt", @"sec", @"appStoreReceiptURL", @"-", 0, 254, val, nil, NO);
    }
}

// ===========================================================================
// MIXED - gethostname, isatty, available memory, MGCopyAnswer, SCDynamicStore, sandbox_check extras
// ===========================================================================
void ORSuiteMIXED(void) {
    {
        char hb[256]; memset(hb, 0, sizeof hb); errno = 0;
        int r = gethostname(hb, sizeof hb); int e = errno;
        V2E(@"INFO|gethostname", @"info", @"gethostname", @"-", r, r == 0 ? 0 : e, r == 0 ? V2Str(hb) : @"fail", nil, YES);
    }
    V2E(@"INFO|isatty.stderr", @"info", @"isatty(2)", @"-", isatty(2), 0, isatty(2) ? @"1" : @"0", nil, YES);
    V2E(@"INFO|isatty.stdin", @"info", @"isatty(0)", @"-", isatty(0), 0, isatty(0) ? @"1" : @"0", nil, YES);
    {
        size_t (*avail)(void) = (size_t (*)(void))dlsym(RTLD_DEFAULT, "os_proc_available_memory");
        if (avail) V2E(@"INFO|availMemory", @"info", @"os_proc_available_memory", @"-", 0, 0, [NSString stringWithFormat:@"%zu", avail()], nil, NO);
        else V2E(@"INFO|availMemory", @"info", @"os_proc_available_memory", @"-", -1, 0, @"nofn", nil, NO);
    }
    // MGCopyAnswer values
    {
        void *mgh = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        CFTypeRef (*mg)(CFStringRef) = mgh ? (CFTypeRef (*)(CFStringRef))dlsym(mgh, "MGCopyAnswer") : NULL;
        NSArray<NSString *> *keys = @[@"ProductType", @"HardwareModel", @"HWModelStr", @"BoardId", @"ProductVersion",
                                      @"BuildVersion", @"DeviceClass", @"ModelNumber", @"RegulatoryModelNumber",
                                      @"DeviceColor", @"SerialNumber", @"UniqueDeviceID",
                                      @"InternationalMobileEquipmentIdentity", @"PasswordProtected",
                                      @"DeviceSupportsBaseband", @"ProductName", @"DeviceSupportsNFC",
                                      @"DeviceSupportsCameraCapture", @"DeviceSupportsLiquidDetection", @"ChipID"];
        for (NSString *k in keys) {
            @autoreleasepool {
                CFTypeRef v = mg ? mg((__bridge CFStringRef)k) : NULL;
                NSString *val = @"nil";
                if (v) {
                    id obj = (__bridge id)v;
                    if ([obj isKindOfClass:[NSString class]]) val = [@"s:" stringByAppendingString:(NSString *)obj];
                    else if ([obj isKindOfClass:[NSNumber class]]) val = [NSString stringWithFormat:@"n:%@", obj];
                    else if ([obj isKindOfClass:[NSData class]]) val = [NSString stringWithFormat:@"data:%lu:%@", (unsigned long)[obj length], V2Hex([obj bytes], (int)([obj length] > 16 ? 16 : [obj length]))];
                    else val = [NSString stringWithFormat:@"t:%@", NSStringFromClass([obj class])];
                    CFRelease(v);
                }
                V2E([NSString stringWithFormat:@"MG|copy|%@", k], @"info", @"MGCopyAnswer", k, v ? 1 : 0, 0, val, nil, YES);
            }
        }
    }
    // SCDynamicStoreCopyProxies (second proxy oracle besides CFNetwork)
    {
        void *sch = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY);
        CFDictionaryRef (*scp)(CFAllocatorRef) = sch ? (CFDictionaryRef (*)(CFAllocatorRef))dlsym(sch, "SCDynamicStoreCopyProxies") : NULL;
        if (scp) {
            CFDictionaryRef d = scp(NULL);
            if (d) {
                NSDictionary *dd = (__bridge NSDictionary *)d;
                NSArray<NSString *> *ks = [dd.allKeys sortedArrayUsingSelector:@selector(compare:)];
                NSMutableArray<NSString *> *kss = [NSMutableArray array];
                for (id k in ks) [kss addObject:[k description] ?: @"?"];
                V2E(@"NET|scproxies", @"net", @"SCDynamicStoreCopyProxies", @"-", (long long)dd.count, 0, [kss componentsJoinedByString:@","], @{@"keys": kss}, YES);
                CFRelease(d);
            } else V2E(@"NET|scproxies", @"net", @"SCDynamicStoreCopyProxies", @"-", 0, 0, @"nil", nil, YES);
        } else V2E(@"NET|scproxies", @"net", @"SCDynamicStoreCopyProxies", @"-", -1, 0, @"nofn", nil, YES);
    }
    // sandbox_check extras
    struct { const char *op; const char *arg; const char *tag; } sb[] = {
        {"file-test-existence", "/var/jb", "exist:/var/jb"},
        {"file-test-existence", "/etc/hosts", "exist:/etc/hosts"},
        {"file-read-metadata", "/var/jb", "meta:/var/jb"},
        {"process-fork", "", "fork"},
        {"process-exec", "/bin/sh", "exec:/bin/sh"},
        {"file-read-data", "/Applications", "read:/Applications"},
    };
    for (int i = 0; i < (int)(sizeof(sb) / sizeof(sb[0])); i++) {
        @autoreleasepool {
            errno = 0;
            int rr = sandbox_check(getpid(), sb[i].op, SANDBOX_CHECK_NO_REPORT, sb[i].arg);
            int ee = errno;
            V2E([NSString stringWithFormat:@"SEC|sbx2|%s", sb[i].tag], @"sec", V2Str(sb[i].op), V2Str(sb[i].arg), rr, ee,
                rr == 0 ? @"allowed" : (rr == 1 ? @"denied" : @"error"), nil, YES);
        }
    }
}

// ===========================================================================
// OBJC2 - dyld private ObjC enumerators (run LAST: dyld private closures)
// ===========================================================================
void ORSuiteOBJC2(void) {
    {
        const char *p0 = _dyld_get_image_name(0);
        unsigned int cnt = 0;
        if (p0) {
            const char **names = objc_copyClassNamesForImage(p0, &cnt);
            V2E(@"OBJC2|copyClassNamesForImage(0)", @"objc", @"objc_copyClassNamesForImage", @"image0",
                (long long)cnt, 0, [NSString stringWithFormat:@"n=%u", cnt], nil, YES);
            if (names) free(names);
        } else {
            V2E(@"OBJC2|copyClassNamesForImage(0)", @"objc", @"objc_copyClassNamesForImage", @"image0", -1, 0, @"nopath", nil, YES);
        }
    }
    void (*fe)(const char *, void (^)(void *, bool)) = (void (*)(const char *, void (^)(void *, bool)))dlsym(RTLD_DEFAULT, "_dyld_for_each_objc_class");
    if (!fe) {
        V2E(@"OBJC2|for_each_objc_class", @"objc", @"_dyld_for_each_objc_class", @"-", -1, 0, @"nofn", nil, YES);
        return;
    }
    NSArray<NSString *> *probe = @[@"NSString", @"ShadowRuleset", @"CraneManager", @"Substitute", @"Frida", @"Choicy"];
    for (NSString *cn in probe) {
        @autoreleasepool {
            __block int c = 0;
            fe(cn.UTF8String, ^(void *cls, bool isLoaded) { (void)cls; (void)isLoaded; c++; });
            V2E([NSString stringWithFormat:@"OBJC2|for_each|%@", cn], @"objc", @"_dyld_for_each_objc_class", cn,
                c, 0, [NSString stringWithFormat:@"n=%d", c], nil, YES);
        }
    }
}

// ===========================================================================
// PREBOOT - children of /private/preboot + their entries (rootless payload dirs)
// ===========================================================================
static NSString *V2NormPrebootChild(NSString *k) {
    if (k.length == 64) {
        NSCharacterSet *nonHex = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet];
        if ([k rangeOfCharacterFromSet:nonHex].location == NSNotFound) return @"<PREBOOT>";
    }
    return k;
}

void ORSuitePREBOOT(void) {
    NSMutableArray<NSString *> *agg = [NSMutableArray array];
    NSMutableArray<NSString *> *jb = [NSMutableArray array];
    DIR *dp = opendir("/private/preboot");
    if (dp) {
        NSMutableArray<NSString *> *kids = [NSMutableArray array];
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            [kids addObject:V2Str(de->d_name)];
        }
        closedir(dp);
        [kids sortUsingSelector:@selector(compare:)];
        for (NSString *k in kids) {
            if ([k.lowercaseString containsString:@"jb"]) [jb addObject:V2NormPrebootChild(k)];
            NSString *sub = [@"/private/preboot" stringByAppendingPathComponent:k];
            DIR *d2 = opendir(sub.UTF8String);
            if (!d2) continue;
            struct dirent *de2; int n = 0;
            NSString *nk = V2NormPrebootChild(k);
            while ((de2 = readdir(d2)) != NULL && n < 50) {
                if (strcmp(de2->d_name, ".") == 0 || strcmp(de2->d_name, "..") == 0) continue;
                n++;
                NSString *bn = V2Str(de2->d_name);
                [agg addObject:[NSString stringWithFormat:@"%@/%@", nk, bn]];
                if ([bn.lowercaseString containsString:@"jb"]) [jb addObject:[NSString stringWithFormat:@"%@/%@", nk, bn]];
            }
            closedir(d2);
        }
    }
    [agg sortUsingSelector:@selector(compare:)];
    [jb sortUsingSelector:@selector(compare:)];
    NSArray<NSString *> *shown = agg.count > 100 ? [agg subarrayWithRange:NSMakeRange(0, 100)] : agg;
    V2E(@"PREBOOT|listing", @"dir", @"preboot children", @"/private/preboot", (long long)agg.count, 0,
        [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)agg.count, ORHex64(ORFNV1a([agg componentsJoinedByString:@"\n"]))],
        @{@"names": shown}, YES);
    V2E(@"PREBOOT|jbNames", @"dir", @"preboot jb names", @"/private/preboot", (long long)jb.count, 0,
        jb.count ? [jb componentsJoinedByString:@","] : @"none", nil, YES);
}

void ORRunV2Suites(void) {
    @try { ORSuitePREBOOT(); } @catch (NSException *ex) { V2E(@"ERR|preboot", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteTRAP(); } @catch (NSException *ex) { V2E(@"ERR|trap", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteJBSYM(); } @catch (NSException *ex) { V2E(@"ERR|jbsym", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteDLOPEN(); } @catch (NSException *ex) { V2E(@"ERR|dlopen", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteRAWSVC(); } @catch (NSException *ex) { V2E(@"ERR|rawsvc", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteSEC2(); } @catch (NSException *ex) { V2E(@"ERR|sec2", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteMIXED(); } @catch (NSException *ex) { V2E(@"ERR|mixed", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
}
