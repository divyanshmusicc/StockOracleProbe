// OracleSuitesRuntime.m - dyld, VM map, memory-string scan, codesign/sandbox, proc_*, ObjC, hook probes.
#import "OracleCore.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <CoreFoundation/CoreFoundation.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/host_info.h>
#import <mach/task_info.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/xattr.h>
#import <sys/utsname.h>
#import <sys/socket.h>
#import <dirent.h>
#import <ifaddrs.h>
#import <spawn.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <stdint.h>
#import <stdbool.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern int ptrace(int _request, pid_t _pid, caddr_t _addr, int _data);
extern kern_return_t task_for_pid(mach_port_t target_tport, int pid, mach_port_t *t);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void *buffer, int buffersize);
extern int proc_pidfdinfo(int pid, int fd, int flavor, void *buffer, int buffersize);
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize);
extern int proc_name(int pid, void *buffer, int buffersize);
extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize);

#ifndef SANDBOX_CHECK_NO_REPORT
#define SANDBOX_CHECK_NO_REPORT 0x0001
#endif

static void RTEmit(NSString *cid, NSString *cls, NSString *api, id input,
                   long long ret, int err, NSString *val, NSDictionary *ext, BOOL strict) {
    [[Oracle shared] emit:cid cls:cls api:api in:input ret:ret err:err val:val ext:ext strict:strict];
}

static NSString *RTStr(const char *s) {
    if (!s) return @"(null)";
    NSString *r = [NSString stringWithUTF8String:s];
    return r ?: @"(nonutf8)";
}

static NSString *RTDigest(NSArray<NSString *> *names) {
    NSArray<NSString *> *sorted = [names sortedArrayUsingSelector:@selector(compare:)];
    return ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"]));
}

// ===========================================================================
// DYLD
// ===========================================================================
typedef struct { const void *imageLoadAddress; const char *imageFilePath; uintptr_t imageFileModDate; } ORDyldImageInfo;
typedef struct {
    uint32_t version;
    uint32_t infoArrayCount;
    const ORDyldImageInfo *infoArray;
    void *notification;
    bool processDetachedFromSharedRegion;
    bool libSystemInitialized;
    const void *dyldImageLoadAddress;
    void *jitInfo;
    const char *dyldVersion;
    const char *errorMessage;
    uintptr_t terminationFlags;
    void *coreSymbolicationShmPage;
    uintptr_t systemOrderFlag;
    uintptr_t uuidArrayCount;
    const void *uuidArray;
    void *dyldAllImageInfosAddress;
    uintptr_t initialImageCount;
} ORDyldInfos;

static const char *kSuspiciousImageTokens[] = {
    "substrate", "ellekit", "libhooker", "tweakinject", "frida", "phantom", "ghost", "crane",
    "libsandy", "cycript", "substitute", "cydia", "sileo", "shadow", "choicy", "liberty",
    "unsub", "abypass", "jbroot", "/var/jb", "/jb/", "trollstore", "dopamine", "palera1n",
    "rocketbootstrap", "preferenceloader", "sslkillswitch", "vnodebypass", "hidejb", "libblackjack",
    NULL
};

static NSArray<NSString *> *RTSuspiciousNames(NSArray<NSString *> *names) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *n in names) {
        NSString *lo = n.lowercaseString;
        for (int i = 0; kSuspiciousImageTokens[i]; i++) {
            if ([lo containsString:[NSString stringWithUTF8String:kSuspiciousImageTokens[i]]]) {
                [out addObject:n];
                break;
            }
        }
    }
    return out;
}

static NSArray<NSString *> *RTPathListsFromInfos(const ORDyldInfos *ai) {
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if (!ai || !ai->infoArray) return names;
    uint32_t n = ai->infoArrayCount;
    if (n > 8192) n = 8192;
    for (uint32_t i = 0; i < n; i++) {
        const char *p = ai->infoArray[i].imageFilePath;
        [names addObject:p ? ORNormPath(RTStr(p)) : @"(null)"];
    }
    return names;
}

static void OREmitDyldInfos(NSString *cid, NSString *api, const ORDyldInfos *ai, NSString *apiDigest) {
    if (!ai) { RTEmit(cid, @"dyld", api, @"-", -1, 0, @"null", nil, YES); return; }
    NSArray<NSString *> *names = RTPathListsFromInfos(ai);
    NSString *d = RTDigest(names);
    NSMutableArray<NSString *> *dups = [NSMutableArray array];
    NSMutableDictionary<NSString *, NSNumber *> *cnt = [NSMutableDictionary dictionary];
    for (NSString *n in names) cnt[n] = @([cnt[n] integerValue] + 1);
    for (NSString *k in cnt) if (cnt[k].integerValue > 1) [dups addObject:[NSString stringWithFormat:@"%dx %@", cnt[k].intValue, k]];
    NSString *val = [NSString stringWithFormat:@"count=%u,d=%@,apiMatch=%d,dupGroups=%lu,ver=%u,dyldVer=%@,err=%@",
                       ai->infoArrayCount, d, (apiDigest && [apiDigest isEqualToString:d]) ? 1 : 0,
                       (unsigned long)dups.count, ai->version, RTStr(ai->dyldVersion), ai->errorMessage ? RTStr(ai->errorMessage) : @"-"];
    RTEmit(cid, @"dyld", api, @"-", ai->infoArrayCount, 0, val,
           @{@"dupNames": dups, @"uuidArrayCount": @(ai->uuidArrayCount), @"uuidArrayNull": @(ai->uuidArray == NULL ? 1 : 0)}, YES);
}

static const char *kDladdrSyms[] = {
    "stat", "lstat", "fstatat", "access", "faccessat", "open", "openat", "fopen", "opendir",
    "readdir", "closedir", "realpath", "readlink", "readlinkat", "uname", "sysctl", "sysctlbyname",
    "gethostname", "getenv", "ptrace", "fork", "connect", "getifaddrs", "task_info", "dlopen",
    "dladdr", "dlsym", "objc_getClassList", "objc_copyClassList", "_dyld_image_count",
    "_dyld_get_image_name", "_dyld_get_image_header", "_dyld_get_image_vmaddr_slide",
    "sandbox_check", "csops", "getattrlist", "getattrlistat", "statfs", "statvfs", "getmntinfo",
    "getfsstat", "host_statistics", "host_statistics64", "host_info", "os_proc_available_memory",
    "CNCopyCurrentNetworkInfo", "CNCopySupportedInterfaces", "SCPreferencesGetValue",
    "SCDynamicStoreCopyValue", "nw_path_uses_interface_type", "nw_interface_get_type",
    "SecTaskCopyValueForEntitlement", "MGCopyAnswer", "syscall", "posix_spawn", "system",
    "dyld_image_path_containing_address", "getxattr", "listxattr", "readdir_r", NULL
};

void ORSuiteDYLD(void) {
    uint32_t n = _dyld_image_count();
    NSMutableArray<NSString *> *names = [NSMutableArray arrayWithCapacity:n];
    NSMutableDictionary<NSString *, NSNumber *> *nameCnt = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSNumber *> *hdrCnt = [NSMutableDictionary dictionary];
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        NSString *s = nm ? ORNormPath(RTStr(nm)) : @"(null)";
        [names addObject:s];
        nameCnt[s] = @([nameCnt[s] integerValue] + 1);
        const struct mach_header *h = _dyld_get_image_header(i);
        NSString *hk = [NSString stringWithFormat:@"%p", (void *)h];
        hdrCnt[hk] = @([hdrCnt[hk] integerValue] + 1);
    }
    NSMutableArray<NSString *> *dupNames = [NSMutableArray array];
    for (NSString *k in nameCnt) if (nameCnt[k].integerValue > 1) [dupNames addObject:[NSString stringWithFormat:@"%dx %@", nameCnt[k].intValue, k]];
    [dupNames sortUsingSelector:@selector(compare:)];
    NSMutableArray<NSString *> *dupHdrs = [NSMutableArray array];
    for (NSString *k in hdrCnt) if (hdrCnt[k].integerValue > 1) [dupHdrs addObject:[NSString stringWithFormat:@"%dx hdr %@", hdrCnt[k].intValue, k]];
    [dupHdrs sortUsingSelector:@selector(compare:)];

    NSString *apiDigest = RTDigest(names);
    NSString *val = [NSString stringWithFormat:@"n=%u,dupNameGroups=%lu,dupHeaderGroups=%lu,d=%@",
                       n, (unsigned long)dupNames.count, (unsigned long)dupHdrs.count, apiDigest];
    NSArray<NSString *> *shown = names;
    if (shown.count > 1400) shown = [shown subarrayWithRange:NSMakeRange(0, 1400)];
    RTEmit(@"DYLD|api.list", @"dyld", @"_dyld_get_image_name", @"all", n, 0, val,
           @{@"dupNames": dupNames, @"dupHeaders": dupHdrs, @"names": shown}, YES);

    NSArray<NSString *> *susp = RTSuspiciousNames(names);
    RTEmit(@"DYLD|api.suspicious", @"dyld", @"_dyld_get_image_name", @"suspicious", (long long)susp.count, 0,
           susp.count ? [susp componentsJoinedByString:@" | "] : @"none", @{@"names": susp}, YES);

    // index 0 identity
    {
        const struct mach_header *h0 = _dyld_get_image_header(0);
        NSString *p0 = _dyld_get_image_name(0) ? ORNormPath(RTStr(_dyld_get_image_name(0))) : @"(null)";
        uint32_t ft = h0 ? h0->filetype : 0;
        uint32_t ct = h0 ? h0->cputype : 0;
        intptr_t sl = _dyld_get_image_vmaddr_slide(0);
        RTEmit(@"DYLD|image0", @"dyld", @"_dyld_get_image_*(0)", @"0", 0, 0,
               [NSString stringWithFormat:@"path=%@,filetype=%u,cputype=%u,slideIsZero=%d", p0, ft, ct, sl == 0 ? 1 : 0], nil, YES);
    }

    // _dyld_get_all_image_infos (via dlsym; often an un-hooked window)
    {
        typedef const ORDyldInfos *(*GetAllFn)(void);
        GetAllFn gai = (GetAllFn)dlsym(RTLD_DEFAULT, "_dyld_get_all_image_infos");
        if (!gai) RTEmit(@"DYLD|allinfos", @"dyld", @"_dyld_get_all_image_infos", @"-", -1, 0, @"nofn", nil, YES);
        else OREmitDyldInfos(@"DYLD|allinfos", @"_dyld_get_all_image_infos", gai(), apiDigest);
    }

    // task_info(TASK_DYLD_INFO)
    {
        struct task_dyld_info td; memset(&td, 0, sizeof td);
        mach_msg_type_number_t ic = TASK_DYLD_INFO_COUNT;
        kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&td, &ic);
        if (kr != KERN_SUCCESS || td.all_image_info_addr == 0) {
            RTEmit(@"DYLD|taskinfo", @"dyld", @"task_info(TASK_DYLD_INFO)", @"-", kr, 0, @"fail", nil, YES);
        } else {
            OREmitDyldInfos(@"DYLD|taskinfo", @"task_info(TASK_DYLD_INFO)", (const ORDyldInfos *)(uintptr_t)td.all_image_info_addr, apiDigest);
        }
    }

    // dladdr() provenance for a list of symbols
    for (int i = 0; kDladdrSyms[i]; i++) {
        @autoreleasepool {
            const char *sym = kDladdrSyms[i];
            void *a = dlsym(RTLD_DEFAULT, sym);
            NSString *cid = [NSString stringWithFormat:@"DLADDR|%s", sym];
            if (!a) { RTEmit(cid, @"dladdr", @"dladdr(dlsym)", RTStr(sym), -1, 0, @"nofn", nil, YES); continue; }
            Dl_info di; memset(&di, 0, sizeof di);
            int r = dladdr(a, &di);
            NSString *val;
            if (r == 0) val = @"dladdr=0";
            else val = [NSString stringWithFormat:@"f=%@,s=%d", di.dli_fname ? ORNormPath(RTStr(di.dli_fname)) : @"(null)", di.dli_sname ? 1 : 0];
            RTEmit(cid, @"dladdr", @"dladdr", RTStr(sym), r, 0, val, nil, YES);
        }
    }
}

// ===========================================================================
// VM map summary (advisory)
// ===========================================================================
void ORSuiteVM(void) {
    size_t sclen = 0; const void *scbase = NULL;
    void *(*gscr)(size_t *) = (void *(*)(size_t *))dlsym(RTLD_DEFAULT, "_dyld_get_shared_cache_range");
    if (gscr) scbase = gscr(&sclen);
    uintptr_t scLo = (uintptr_t)scbase, scHi = scLo + (uintptr_t)sclen;

    vm_address_t addr = 0;
    int total = 0, execNS = 0, rx = 0, rw = 0, rwx = 0;
    unsigned long long execNSBytes = 0;
    NSMutableArray<NSString *> *execList = [NSMutableArray array];
    while (total < 20000) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info; memset(&info, 0, sizeof info);
        mach_msg_type_number_t ic = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &ic, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        total++;
        vm_prot_t p = info.protection;
        int inSC = (scHi > scLo) && ((uintptr_t)addr >= scLo) && ((uintptr_t)addr < scHi);
        if ((p & VM_PROT_EXECUTE) && !inSC) {
            execNS++; execNSBytes += size;
            if (execList.count < 120) [execList addObject:[NSString stringWithFormat:@"%llu|%x", (unsigned long long)size, (unsigned)p]];
        }
        if ((p & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) rw++;
        if ((p & (VM_PROT_READ | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_EXECUTE)) rx++;
        if ((p & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) rwx++;
        if (addr + size <= addr) break;
        addr += size;
    }
    NSString *val = [NSString stringWithFormat:@"regions=%d,execNonSC=%d,execNonSCMB=%llu,rx=%d,rw=%d,rwx=%d",
                       total, execNS, execNSBytes >> 20, rx, rw, rwx];
    RTEmit(@"VM|regions", @"mem", @"vm_region_64", @"self", total, 0, val,
           @{@"exec": execList, @"sharedCache": scbase ? [NSString stringWithFormat:@"%llx+%zu", (unsigned long long)scLo, sclen] : @"?"}, NO);
}

// ===========================================================================
// MEMSTR - scan own readable memory for artifact strings.
// Tokens are stored HEX-encoded so the probe's own binary/heap never contains
// the plaintext tokens; the matcher decodes bytes transiently on the stack.
// Token names live only in tools/oracle_diff.py (t00..t31).
// ===========================================================================
static const char *kTokHex[] = {
    "5068616e746f6d", "47686f73743136", "47686f73742e64796c6962", "2e636f6d2e6170706c652e636d",
    "636f6d2e7068616e746f6d", "6c696273616e6479", "6c696253616e6479", "5068616e746f6d2d50726f66696c65",
    "547765616b496e6a656374", "6c6962737562737472617465", "537562737472617465", "456c6c654b6974",
    "656c6c656b6974", "6c6962686f6f6b6572", "6c6962626c61636b6a61636b", "5f5f5f4372616e655f436f6e7461696e657273",
    "5f5f5f5068616e746f6d5f436f6e7461696e657273", "2e6a62726f6f74", "2f7661722f6a62", "6672696461",
    "4672696461", "4372616e654d616e61676572", "6372616e657072656673", "41425061747465726e",
    "536861646f7752756c65736574", "412d427970617373", "6c69626a61696c627265616b", "6a61696c627265616b64",
    "73696c656f", "53696c656f", "2f2e66696c65", "737562737472617465"
};
#define OR_TOK_COUNT ((int)(sizeof(kTokHex) / sizeof(kTokHex[0])))

static inline unsigned char ORHexByte(char c) {
    if (c >= '0' && c <= '9') return (unsigned char)(c - '0');
    if (c >= 'a' && c <= 'f') return (unsigned char)(c - 'a' + 10);
    return 0;
}
static inline unsigned char ORTokByte(const char *hex, int i) {
    return (unsigned char)((ORHexByte(hex[i * 2]) << 4) | ORHexByte(hex[i * 2 + 1]));
}

static long ORCountToken(const unsigned char *hay, size_t hlen, const char *hex) {
    size_t tl = strlen(hex) / 2;
    if (tl < 3) return 0;
    unsigned char first = ORTokByte(hex, 0);
    long count = 0;
    const unsigned char *p = hay, *end = hay + hlen;
    while (p < end) {
        const unsigned char *q = (const unsigned char *)memchr(p, first, (size_t)(end - p));
        if (!q) break;
        if ((size_t)(end - q) >= tl) {
            size_t j = 1;
            for (; j < tl; j++) if (q[j] != ORTokByte(hex, (int)j)) break;
            if (j == tl) { count++; p = q + tl; continue; }
        }
        p = q + 1;
    }
    return count;
}

void ORSuiteMEMSTR(void) {
    long counts[OR_TOK_COUNT];
    for (int i = 0; i < OR_TOK_COUNT; i++) counts[i] = 0;

    size_t sclen = 0; const void *scbase = NULL;
    void *(*gscr)(size_t *) = (void *(*)(size_t *))dlsym(RTLD_DEFAULT, "_dyld_get_shared_cache_range");
    if (gscr) scbase = gscr(&sclen);
    uintptr_t scLo = (uintptr_t)scbase, scHi = scLo + (uintptr_t)sclen;

    const size_t CHUNK = 2 * 1024 * 1024;
    unsigned char *buf = (unsigned char *)malloc(CHUNK);
    vm_address_t addr = 0;
    int regions = 0;
    unsigned long long scanned = 0;
    const unsigned long long SCAN_CAP = 700ULL * 1024 * 1024;
    while (buf && regions < 20000 && scanned < SCAN_CAP) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info; memset(&info, 0, sizeof info);
        mach_msg_type_number_t ic = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        vm_address_t a = addr;
        kern_return_t kr = vm_region_64(mach_task_self(), &a, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &ic, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        regions++;
        int inSC = (scHi > scLo) && ((uintptr_t)a >= scLo) && ((uintptr_t)a < scHi);
        BOOL readable = (info.protection & VM_PROT_READ) != 0;
        if (readable && !inSC && size <= 256ULL * 1024 * 1024) {
            vm_address_t cur = a;
            vm_address_t rend = a + size;
            while (cur < rend && scanned < SCAN_CAP) {
                vm_size_t want = (vm_size_t)CHUNK;
                if ((vm_address_t)want > rend - cur) want = (vm_size_t)(rend - cur);
                vm_size_t got = 0;
                kern_return_t r2 = vm_read_overwrite(mach_task_self(), cur, want, (vm_address_t)buf, &got);
                if (r2 != KERN_SUCCESS || got == 0) break;
                scanned += got;
                for (int t = 0; t < OR_TOK_COUNT; t++) counts[t] += ORCountToken(buf, (size_t)got, kTokHex[t]);
                cur += got;
            }
        }
        if (a + size <= addr) break;
        addr = a + size;
    }
    if (buf) free(buf);

    long hits = 0; int nz = 0;
    NSMutableDictionary *ext = [NSMutableDictionary dictionary];
    for (int t = 0; t < OR_TOK_COUNT; t++) {
        if (counts[t] > 0) {
            hits += counts[t]; nz++;
            NSString *key = [NSString stringWithFormat:@"t%02d", t];
            ext[key] = @(counts[t]);
            RTEmit([NSString stringWithFormat:@"MEMSTR|hit|%@", key], @"memstr", @"memscan", @"self", counts[t], 0,
                   [NSString stringWithFormat:@"n=%ld", counts[t]], nil, YES);
        }
    }
    ext[@"mb"] = @(scanned >> 20);
    ext[@"regions"] = @(regions);
    RTEmit(@"MEMSTR|scan", @"memstr", @"memscan", @"self", hits, 0,
           [NSString stringWithFormat:@"hits=%ld,tokens=%d", hits, nz], ext, YES);
}

// ===========================================================================
// SEC - SecTask entitlements, csops, sandbox_check, task_for_pid
// ===========================================================================
void ORSuiteSEC(void) {
    void *sech = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *(*taskFromSelf)(CFAllocatorRef) = sech ? (void *(*)(CFAllocatorRef))dlsym(sech, "SecTaskCreateFromSelf") : NULL;
    CFTypeRef (*copyEnt)(void *, CFStringRef, CFErrorRef *) = sech ? (CFTypeRef (*)(void *, CFStringRef, CFErrorRef *))dlsym(sech, "SecTaskCopyValueForEntitlement") : NULL;
    void *task = taskFromSelf ? taskFromSelf(kCFAllocatorDefault) : NULL;

    NSArray<NSString *> *keys = @[@"get-task-allow", @"task_for_pid-allow", @"platform-application",
                                  @"dynamic-codesigning", @"run-unsigned-code", @"com.apple.private.cs.debugger",
                                  @"com.apple.security.get-task-allow", @"application-identifier",
                                  @"com.apple.developer.team-identifier", @"aps-environment",
                                  @"keychain-access-groups", @"com.apple.developer.associated-domains"];
    for (NSString *k in keys) {
        @autoreleasepool {
            CFTypeRef v = (task && copyEnt) ? copyEnt(task, (__bridge CFStringRef)k, NULL) : NULL;
            NSString *val = @"nil";
            if (v) {
                id obj = (__bridge id)v;
                if ([obj isKindOfClass:[NSString class]]) val = [@"s:" stringByAppendingString:(NSString *)obj];
                else if ([obj isKindOfClass:[NSNumber class]]) val = [NSString stringWithFormat:@"n:%@", obj];
                else if ([obj isKindOfClass:[NSArray class]]) val = [NSString stringWithFormat:@"arr:%lu", (unsigned long)[obj count]];
                else if ([obj isKindOfClass:[NSDictionary class]]) val = [NSString stringWithFormat:@"dict:%lu", (unsigned long)[obj count]];
                else val = [NSString stringWithFormat:@"t:%@", NSStringFromClass([obj class])];
                CFRelease(v);
            }
            RTEmit([NSString stringWithFormat:@"SEC|task.ent|%@", k], @"sec", @"SecTaskCopyValueForEntitlement", k,
                   v ? 1 : 0, 0, val, nil, YES);
        }
    }
    CFDictionaryRef (*copyEnts)(void *, CFArrayRef, CFErrorRef *) = sech ? (CFDictionaryRef (*)(void *, CFArrayRef, CFErrorRef *))dlsym(sech, "SecTaskCopyValuesForEntitlements") : NULL;
    if (task && copyEnts) {
        CFDictionaryRef d = copyEnts(task, (__bridge CFArrayRef)keys, NULL);
        if (d) {
            NSDictionary *dd = (__bridge NSDictionary *)d;
            NSMutableArray<NSString *> *present = [NSMutableArray array];
            for (NSString *k in keys) if (dd[k]) [present addObject:k];
            [present sortUsingSelector:@selector(compare:)];
            RTEmit(@"SEC|task.ents.plural", @"sec", @"SecTaskCopyValuesForEntitlements", @"-", (long long)dd.count, 0,
                   [present componentsJoinedByString:@","] ?: @"none", nil, YES);
            CFRelease(d);
        } else RTEmit(@"SEC|task.ents.plural", @"sec", @"SecTaskCopyValuesForEntitlements", @"-", 0, 0, @"nil", nil, YES);
    } else RTEmit(@"SEC|task.ents.plural", @"sec", @"SecTaskCopyValuesForEntitlements", @"-", 0, 0, @"nofn", nil, YES);

    CFStringRef (*copySign)(void *, CFErrorRef *) = sech ? (CFStringRef (*)(void *, CFErrorRef *))dlsym(sech, "SecTaskCopySigningIdentifier") : NULL;
    if (task && copySign) {
        CFStringRef s = copySign(task, NULL);
        RTEmit(@"SEC|task.signingID", @"sec", @"SecTaskCopySigningIdentifier", @"-", 0, 0,
               s ? [NSString stringWithFormat:@"s:%@", (__bridge NSString *)s] : @"nil", nil, YES);
        if (s) CFRelease(s);
    } else RTEmit(@"SEC|task.signingID", @"sec", @"SecTaskCopySigningIdentifier", @"-", 0, 0, @"nofn", nil, YES);
    if (task) CFRelease(task);

    // csops status
    {
        uint32_t flags = 0; errno = 0;
        int r = csops(getpid(), 0, &flags, 4); int e = errno;
        if (r == 0) {
            RTEmit(@"SEC|csops.status", @"sec", @"csops(CS_OPS_STATUS)", @"self", 0, 0,
                   [NSString stringWithFormat:@"flags=%08x", flags],
                   @{@"CS_VALID": @((flags & 0x1) != 0), @"CS_GET_TASK_ALLOW": @((flags & 0x4) != 0),
                     @"CS_INSTALLER": @((flags & 0x8) != 0), @"CS_HARD": @((flags & 0x100) != 0),
                     @"CS_KILL": @((flags & 0x200) != 0), @"CS_RESTRICT": @((flags & 0x800) != 0),
                     @"CS_ENFORCEMENT": @((flags & 0x1000) != 0), @"CS_REQUIRE_LV": @((flags & 0x2000) != 0),
                     @"CS_PLATFORM_BINARY": @((flags & 0x04000000) != 0), @"CS_DEBUGGED": @((flags & 0x10000000) != 0)}, YES);
        } else {
            RTEmit(@"SEC|csops.status", @"sec", @"csops(CS_OPS_STATUS)", @"self", r, e, @"fail", nil, YES);
        }
    }
    // csops read-only ops
    struct { unsigned op; const char *name; int kind; } ops[] = {
        {5, "cdhash", 1}, {6, "pidoffset", 2}, {7, "entitlements_blob", 3}, {10, "blob", 3},
        {11, "identity", 4}, {14, "teamid", 4}, {16, "der_entitlements", 3}, {17, "validation_category", 5},
        {18, "cdhash_with_info", 1}
    };
    for (int i = 0; i < (int)(sizeof(ops) / sizeof(ops[0])); i++) {
        @autoreleasepool {
            unsigned char b[16384]; memset(b, 0, sizeof b); errno = 0;
            int r = csops(getpid(), ops[i].op, b, sizeof b); int e = errno;
            NSString *cid = [NSString stringWithFormat:@"SEC|csops.%s", ops[i].name];
            if (r != 0) { RTEmit(cid, @"sec", @"csops", [NSString stringWithFormat:@"op=%u", ops[i].op], r, e, @"fail", nil, YES); continue; }
            NSString *val = @"?";
            if (ops[i].kind == 1) {
                NSMutableString *h = [NSMutableString string];
                for (int j = 0; j < 20; j++) [h appendFormat:@"%02x", b[j]];
                val = [NSString stringWithFormat:@"hex=%@", h];
            } else if (ops[i].kind == 2) {
                int64_t v; memcpy(&v, b, 8);
                val = [NSString stringWithFormat:@"i64=%lld", (long long)v];
            } else if (ops[i].kind == 3) {
                int xml = 0, gta = 0, plat = 0;
                for (int j = 0; j + 5 < (int)sizeof b; j++) {
                    if (!xml && b[j] == '<' && b[j + 1] == '?' && b[j + 2] == 'x') xml = 1;
                    if (!gta && !memcmp(b + j, "get-task-allow", 14)) gta = 1;
                    if (!plat && !memcmp(b + j, "platform-application", 20)) plat = 1;
                    if (xml && gta && plat) break;
                }
                val = [NSString stringWithFormat:@"xml=%d,gta=%d,plat=%d", xml, gta, plat];
            } else if (ops[i].kind == 4) {
                b[sizeof(b) - 1] = 0;
                val = [NSString stringWithFormat:@"s:%s", (const char *)b];
            } else {
                uint32_t v; memcpy(&v, b, 4);
                val = [NSString stringWithFormat:@"u32=%u", v];
            }
            RTEmit(cid, @"sec", @"csops", [NSString stringWithFormat:@"op=%u", ops[i].op], 0, 0, val, nil, YES);
        }
    }
    // foreign pid csops
    {
        uint32_t f = 0; errno = 0;
        int r = csops(1, 0, &f, 4); int e = errno;
        RTEmit(@"SEC|csops.foreign.pid1", @"sec", @"csops(pid=1)", @"1", r, e, r == 0 ? @"SUCCESS" : @"fail", nil, YES);
    }
    {
        uint32_t f = 0; errno = 0;
        int r = csops(getppid(), 0, &f, 4); int e = errno;
        RTEmit(@"SEC|csops.foreign.ppid", @"sec", @"csops(ppid)", @"ppid", r, e, r == 0 ? @"SUCCESS" : @"fail", nil, YES);
    }

    // sandbox_check probes
    NSArray<NSString *> *svc = @[@"com.apple.springboard", @"com.apple.backboardd", @"com.apple.mobilegestalt.xpc",
                                 @"com.opa334.sandyd", @"com.opa334.jailbreakd", @"com.opa334.crane",
                                 @"org.coolstar.sileo", @"com.sileo.repo", @"eu.heili.ellekit", @"com.opa334.dopamine"];
    for (NSString *s in svc) {
        @autoreleasepool {
            errno = 0;
            int rr = sandbox_check(getpid(), "mach-lookup", SANDBOX_CHECK_NO_REPORT, s.UTF8String);
            int ee = errno;
            RTEmit([NSString stringWithFormat:@"SEC|sbx.mach|%@", s], @"sec", @"sandbox_check(mach-lookup)", s, rr, ee,
                   rr == 0 ? @"allowed" : (rr == 1 ? @"denied" : @"error"), nil, YES);
        }
    }
    {
        errno = 0;
        int rr = sandbox_check(getpid(), "syscall-unix", SANDBOX_CHECK_NO_REPORT, (void *)510);
        int ee = errno;
        RTEmit(@"SEC|sbx.syscall510", @"sec", @"sandbox_check(syscall-unix,510)", @"510", rr, ee,
               rr == 0 ? @"allowed" : (rr == 1 ? @"denied" : @"error"), nil, YES);
    }
    NSArray<NSString *> *fpaths = @[@"/var/jb", @"/var/mobile/Library/Preferences/.com.apple.cm",
                                    @"/private/var/mobile/Library/SMS", @"/etc/hosts", NSHomeDirectory()];
    for (NSString *p in fpaths) {
        @autoreleasepool {
            NSString *key = ORNormPath(p);
            errno = 0;
            int rr = sandbox_check(getpid(), "file-read-data", SANDBOX_CHECK_NO_REPORT, p.UTF8String);
            int ee = errno;
            RTEmit([NSString stringWithFormat:@"SEC|sbx.read|%@", key], @"sec", @"sandbox_check(file-read-data)", p, rr, ee,
                   rr == 0 ? @"allowed" : (rr == 1 ? @"denied" : @"error"), nil, YES);
        }
    }

    // task_for_pid
    {
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t kr = task_for_pid(mach_task_self(), getpid(), &port);
        RTEmit(@"SEC|task_for_pid.self", @"sec", @"task_for_pid(self)", @"self", kr, 0,
               kr == KERN_SUCCESS ? @"ok" : [NSString stringWithFormat:@"fail:%d", kr], nil, YES);
        if (port != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), port);
    }
    {
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t kr = task_for_pid(mach_task_self(), 1, &port);
        RTEmit(@"SEC|task_for_pid.pid1", @"sec", @"task_for_pid(1)", @"1", kr, 0,
               kr == KERN_SUCCESS ? @"ok" : [NSString stringWithFormat:@"fail:%d", kr], nil, YES);
        if (port != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), port);
    }
}

// ===========================================================================
// PROC - proc_pidinfo family (kernel-backed views; completely un-hooked in most tweaks)
// ===========================================================================
#define OR_MAXPATHLEN 1024
struct or_vinfo_stat {
    uint32_t vst_dev; uint16_t vst_mode; uint16_t vst_nlink; uint64_t vst_ino;
    uint32_t vst_uid; uint32_t vst_gid;
    int64_t vst_atime; int64_t vst_atimensec; int64_t vst_mtime; int64_t vst_mtimensec;
    int64_t vst_ctime; int64_t vst_ctimensec; int64_t vst_birthtime; int64_t vst_birthtimensec;
    int64_t vst_size; int64_t vst_blocks; int32_t vst_blksize; uint32_t vst_flags;
    uint32_t vst_gen; uint32_t vst_rdev; int64_t vst_qspare[2];
};
struct or_vnode_info { struct or_vinfo_stat vi_stat; int vi_type; int vi_pad; fsid_t vi_fsid; };
struct or_vnode_info_path { struct or_vnode_info vip_vi; char vip_path[OR_MAXPATHLEN]; };
struct or_proc_fileinfo { uint32_t fi_openflags; uint32_t fi_status; int64_t fi_offset; int32_t fi_type; uint32_t fi_guardflags; };
struct or_vnode_fdinfowithpath { struct or_proc_fileinfo pfi; struct or_vnode_info_path pvip; };
struct or_proc_regioninfo {
    uint32_t pri_protection; uint32_t pri_max_protection; uint32_t pri_inheritance; uint32_t pri_flags;
    uint64_t pri_offset; uint32_t pri_behavior; uint32_t pri_user_wired_count; uint32_t pri_user_tag;
    uint32_t pri_pages_resident; uint32_t pri_pages_shared_now_private; uint32_t pri_pages_swapped_out;
    uint32_t pri_pages_dirtied; uint32_t pri_ref_count; uint32_t pri_shadow_depth; uint32_t pri_share_mode;
    uint32_t pri_private_pages_resident; uint32_t pri_shared_pages_resident; uint32_t pri_obj_id;
    uint32_t pri_depth; uint64_t pri_address; uint64_t pri_size;
};
struct or_proc_regionwithpathinfo { struct or_proc_regioninfo prp_prinfo; struct or_vnode_info_path prp_vip; };
struct or_proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; };

__attribute__((noinline)) static int ORProbeAnchor(void) { return 42; }

void ORSuitePROC(void) {
    pid_t me = getpid();

    // --- fd list + per-fd vnode paths ---
    {
        struct or_proc_fdinfo fds[1024]; memset(fds, 0, sizeof fds);
        errno = 0;
        int n = proc_pidinfo(me, 1 /*PROC_PIDLISTFDS*/, 0, fds, (int)sizeof fds);
        int e = errno;
        if (n <= 0) {
            RTEmit(@"PROC|fds", @"proc", @"proc_pidinfo(PROC_PIDLISTFDS)", @"self", n, e, @"fail", nil, YES);
        } else {
            int cnt = n / (int)sizeof(struct or_proc_fdinfo);
            NSMutableArray<NSString *> *entries = [NSMutableArray array];
            for (int i = 0; i < cnt && i < 1024; i++) {
                if (fds[i].proc_fdtype == 1 /*VNODE*/) {
                    struct or_vnode_fdinfowithpath vp; memset(&vp, 0, sizeof vp);
                    int r = proc_pidfdinfo(me, fds[i].proc_fd, 2 /*PROC_PIDFDVNODEPATHINFO*/, &vp, (int)sizeof vp);
                    if (r > 0 && vp.pvip.vip_path[0]) {
                        [entries addObject:[NSString stringWithFormat:@"vnode:%@", ORNormPath(RTStr(vp.pvip.vip_path))]];
                        continue;
                    }
                }
                [entries addObject:[NSString stringWithFormat:@"type%u", fds[i].proc_fdtype]];
            }
            NSArray<NSString *> *sorted = [entries sortedArrayUsingSelector:@selector(compare:)];
            RTEmit(@"PROC|fds", @"proc", @"proc_pidinfo(PROC_PIDLISTFDS)", @"self", cnt, 0,
                   [NSString stringWithFormat:@"n=%d,d=%@", cnt, ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"]))],
                   @{@"entries": sorted}, YES);
        }
    }

    // --- region path enumeration (PROC_PIDREGIONPATHINFO) ---
    {
        uint64_t addr = 0;
        int count = 0, withPath = 0, lastErr = 0;
        NSMutableDictionary<NSString *, NSNumber *> *pathCounts = [NSMutableDictionary dictionary];
        NSMutableDictionary<NSString *, NSString *> *pathMeta = [NSMutableDictionary dictionary];
        while (count < 8000) {
            struct or_proc_regionwithpathinfo rwp; memset(&rwp, 0, sizeof rwp);
            errno = 0;
            int r = proc_pidinfo(me, 8 /*PROC_PIDREGIONPATHINFO*/, addr, &rwp, (int)sizeof rwp);
            if (r <= 0) { lastErr = errno; break; }
            uint64_t a = rwp.prp_prinfo.pri_address;
            uint64_t sz = rwp.prp_prinfo.pri_size;
            if (sz == 0) break;
            count++;
            if (rwp.prp_vip.vip_path[0]) {
                NSString *pp = ORNormPath(RTStr(rwp.prp_vip.vip_path));
                withPath++;
                pathCounts[pp] = @([pathCounts[pp] integerValue] + 1);
                if (!pathMeta[pp]) pathMeta[pp] = [NSString stringWithFormat:@"prot=%x,szMB=%llu", rwp.prp_prinfo.pri_protection, (unsigned long long)(sz >> 20)];
            }
            if (a + sz <= addr) break;
            addr = a + sz;
        }
        NSMutableArray<NSString *> *uniq = [NSMutableArray array];
        for (NSString *p in pathCounts) [uniq addObject:[NSString stringWithFormat:@"%@ (x%@,%@)", p, pathCounts[p], pathMeta[p] ?: @"?"]];
        [uniq sortUsingSelector:@selector(compare:)];
        NSArray<NSString *> *keysSorted = [pathCounts.allKeys sortedArrayUsingSelector:@selector(compare:)];
        RTEmit(@"PROC|regionPaths", @"proc", @"proc_pidinfo(PROC_PIDREGIONPATHINFO)", @"self", count, lastErr,
               [NSString stringWithFormat:@"regions=%d,withPath=%d,uniq=%lu,d=%@", count, withPath, (unsigned long)pathCounts.count, RTDigest(keysSorted)],
               @{@"paths": uniq.count > 200 ? [uniq subarrayWithRange:NSMakeRange(0, 200)] : uniq}, YES);
    }

    // --- proc_regionfilename on our own code address ---
    {
        char buf[4096]; memset(buf, 0, sizeof buf);
        errno = 0;
        int r = proc_regionfilename(me, (uint64_t)(uintptr_t)&ORProbeAnchor, buf, sizeof buf);
        int e = errno;
        RTEmit(@"PROC|regionfilename", @"proc", @"proc_regionfilename", @"self", r, r > 0 ? 0 : e,
               r > 0 ? ORNormPath(RTStr(buf)) : @"fail", nil, YES);
    }

    // --- proc_name / proc_pidpath self + pid 1 ---
    {
        char b[4096]; memset(b, 0, sizeof b);
        int r = proc_name(me, b, 64);
        RTEmit(@"PROC|name.self", @"proc", @"proc_name(self)", @"self", r, 0, r > 0 ? RTStr(b) : @"fail", nil, YES);
        memset(b, 0, sizeof b);
        r = proc_name(1, b, 64);
        RTEmit(@"PROC|name.1", @"proc", @"proc_name(1)", @"1", r, 0, r > 0 ? RTStr(b) : @"fail", nil, YES);
        memset(b, 0, sizeof b);
        r = proc_pidpath(me, b, sizeof b);
        RTEmit(@"PROC|pidpath.self", @"proc", @"proc_pidpath(self)", @"self", r, r > 0 ? 0 : errno,
               r > 0 ? ORNormPath(RTStr(b)) : @"fail", nil, YES);
        memset(b, 0, sizeof b); errno = 0;
        r = proc_pidpath(1, b, sizeof b);
        RTEmit(@"PROC|pidpath.1", @"proc", @"proc_pidpath(1)", @"1", r, r > 0 ? 0 : errno, r > 0 ? RTStr(b) : @"fail", nil, YES);
    }

    // --- proc_listpids + suspicious daemon names ---
    {
        errno = 0;
        int need = proc_listpids(1 /*PROC_ALL_PIDS*/, 0, NULL, 0);
        if (need <= 0) {
            RTEmit(@"PROC|listpids", @"proc", @"proc_listpids(PROC_ALL_PIDS)", @"all", need, errno, @"fail", nil, YES);
        } else {
            int cap = need + 256;
            void *buf = malloc((size_t)cap);
            memset(buf, 0, (size_t)cap);
            int got = proc_listpids(1, 0, buf, cap);
            int cnt = got > 0 ? got / (int)sizeof(int) : 0;
            NSMutableArray<NSString *> *names = [NSMutableArray array];
            NSArray<NSString *> *marks = @[@"sshd", @"dropbear", @"frida", @"sileo", @"cydia", @"filza", @"newterm",
                                           @"sandy", @"jailbreak", @"unc0ver", @"dopamine", @"palera1n", @"trollstore",
                                           @"opainject", @"crane", @"xxtouch", @"ngserviced", @"shadow"];
            NSMutableArray<NSString *> *susp = [NSMutableArray array];
            for (int i = 0; i < cnt; i++) {
                int pid = ((int *)buf)[i];
                if (pid <= 0) continue;
                char nm[64]; memset(nm, 0, sizeof nm);
                if (proc_name(pid, nm, sizeof nm) > 0) {
                    NSString *ns = RTStr(nm);
                    if (ns.length) {
                        [names addObject:ns];
                        NSString *lo = ns.lowercaseString;
                        for (NSString *m in marks) if ([lo containsString:m]) { [susp addObject:[NSString stringWithFormat:@"%@(%d)", ns, pid]]; break; }
                    }
                }
            }
            [susp sortUsingSelector:@selector(compare:)];
            RTEmit(@"PROC|listpids", @"proc", @"proc_listpids(PROC_ALL_PIDS)", @"all", cnt, 0,
                   [NSString stringWithFormat:@"n=%d,susp=%lu", cnt, (unsigned long)susp.count],
                   @{@"suspicious": susp}, YES);
            free(buf);
        }
    }

    // --- foreign proc_pidinfo ---
    {
        unsigned char sb[64]; memset(sb, 0, sizeof sb); errno = 0;
        int r = proc_pidinfo(1, 13 /*PROC_PIDT_SHORTBSDINFO*/, 0, sb, (int)sizeof sb);
        int e = errno;
        NSString *val = @"fail";
        if (r > 0) {
            uint32_t pid = 0, ppid = 0; memcpy(&pid, sb, 4); memcpy(&ppid, sb + 4, 4);
            val = [NSString stringWithFormat:@"ok,pid=%u,ppid=%u", pid, ppid];
        }
        RTEmit(@"PROC|pidinfo.1", @"proc", @"proc_pidinfo(1,SHORTBSDINFO)", @"1", r, r > 0 ? 0 : e, val, nil, YES);
    }
}

// ===========================================================================
// OBJC - class lookups and IMP provenance
// ===========================================================================
void ORSuiteOBJC(void) {
    NSArray<NSString *> *probeClasses = @[@"ShadowRuleset", @"Shadow", @"UnSub", @"Choicy", @"Liberty", @"FlyJB",
                                          @"ABypass", @"VnodeBypass", @"HideJB", @"SubstrateLoader", @"Substrate",
                                          @"CraneManager", @"CraneApplication", @"Cydia", @"Sileo", @"Saily", @"Zebra",
                                          @"Filza", @"Falcon", @"Frida", @"Gum", @"CocoaTop", @"Dopamine", @"palera1n",
                                          @"TrollStore", @"TrollHelper", @"FLEX", @"FLEXManager", @"HSTracker", @"Sandy"];
    for (NSString *cn in probeClasses) {
        @autoreleasepool {
            Class c1 = objc_getClass(cn.UTF8String);
            Class c2 = NSClassFromString(cn);
            RTEmit([NSString stringWithFormat:@"OBJC|lookup|%@", cn], @"objc", @"objc_getClass+NSClassFromString", cn,
                   (c1 ? 1 : 0) + (c2 ? 2 : 0), 0, (c1 || c2) ? @"FOUND" : @"absent", nil, YES);
        }
    }
    {
        int nl = objc_getClassList(NULL, 0);
        unsigned int nc = 0;
        Class *list = objc_copyClassList(&nc);
        NSMutableArray<NSString *> *susp = [NSMutableArray array];
        NSArray<NSString *> *marks = @[@"substrate", @"cydia", @"sileo", @"crane", @"phantom", @"ghost", @"shadow",
                                       @"tweak", @"hooker", @"ellekit", @"frida", @"trollstore", @"dopamine", @"palera1n",
                                       @"choicy", @"liberty", @"unsub", @"abypass", @"filza", @"zebra", @"saily",
                                       @"cycript", @"sandy", @"libhooker", @"hidejb"];
        if (list) {
            for (unsigned int i = 0; i < nc; i++) {
                const char *nm = class_getName(list[i]);
                if (!nm) continue;
                NSString *lo = RTStr(nm).lowercaseString;
                for (NSString *m in marks) if ([lo containsString:m]) { [susp addObject:RTStr(nm)]; break; }
            }
            free(list);
        }
        [susp sortUsingSelector:@selector(compare:)];
        RTEmit(@"OBJC|classList", @"objc", @"objc_copyClassList", @"all", nc, 0,
               [NSString stringWithFormat:@"copy=%u,getClassList=%d,susp=%lu", nc, nl, (unsigned long)susp.count],
               @{@"suspicious": susp.count > 100 ? [susp subarrayWithRange:NSMakeRange(0, 100)] : susp}, YES);
    }
    struct { const char *cls; const char *sel; } imps[] = {
        {"NSFileManager", "fileExistsAtPath:isDirectory:"},
        {"NSFileManager", "contentsOfDirectoryAtPath:error:"},
        {"NSFileManager", "destinationOfSymbolicLinkAtPath:error:"},
        {"NSFileManager", "attributesOfItemAtPath:error:"},
        {"NSProcessInfo", "operatingSystemVersion"},
        {"NSProcessInfo", "environment"},
        {"UIDevice", "systemVersion"},
        {"UIDevice", "identifierForVendor"},
        {"NSUserDefaults", "initWithSuiteName:"},
        {"NSUserDefaults", "addSuiteNamed:"},
        {"NSBundle", "bundleIdentifier"},
        {"UIApplication", "canOpenURL:"},
        {"UIScreen", "bounds"},
        {"UIScreen", "scale"},
        {"NSURL", "getResourceValue:forKey:error:"},
        {"NSData", "initWithContentsOfFile:options:error:"},
        {"NSUserDefaults", "objectForKey:"}
    };
    for (int i = 0; i < (int)(sizeof(imps) / sizeof(imps[0])); i++) {
        @autoreleasepool {
            Class c = objc_getClass(imps[i].cls);
            SEL s = sel_registerName(imps[i].sel);
            Method m = c ? class_getInstanceMethod(c, s) : NULL;
            IMP imp = m ? method_getImplementation(m) : NULL;
            NSString *cid = [NSString stringWithFormat:@"OBJC|imp|%s|%s", imps[i].cls, imps[i].sel];
            if (!imp) { RTEmit(cid, @"objc", @"IMP provenance", RTStr(imps[i].sel), -1, 0, @"nomethod", nil, YES); continue; }
            Dl_info di; memset(&di, 0, sizeof di);
            int r = dladdr((const void *)imp, &di);
            NSString *val;
            if (r == 0) val = @"imp=1,dladdr=0";
            else val = [NSString stringWithFormat:@"imp=1,dladdr=%d,f=%@", r, di.dli_fname ? ORNormPath(RTStr(di.dli_fname)) : @"(null)"];
            RTEmit(cid, @"objc", @"IMP provenance", RTStr(imps[i].sel), r, 0, val, nil, YES);
        }
    }
}

// ===========================================================================
// HOOK - symbol presence, prologue fingerprints, GOT-vs-dlsym
// ===========================================================================
static const char *kHookSyms[] = {
    "stat", "lstat", "access", "faccessat", "fopen", "opendir", "readdir", "closedir", "realpath",
    "open", "openat", "syscall", "getattrlist", "getattrlistat", "statfs", "statvfs", "fstatfs",
    "fstatvfs", "getmntinfo", "getfsstat", "uname", "sysctlbyname", "sysctl", "gethostname",
    "getifaddrs", "host_statistics", "host_statistics64", "host_info", "sandbox_check", "csops",
    "getenv", "ptrace", "fork", "connect", "task_info", "dlopen", "dladdr", "objc_getClassList",
    "objc_copyClassList", "_dyld_get_image_name", "_dyld_get_image_header", "_dyld_get_image_vmaddr_slide",
    "dyld_image_path_containing_address", "os_proc_available_memory", "CNCopyCurrentNetworkInfo",
    "CNCopySupportedInterfaces", "SCPreferencesGetValue", "SCDynamicStoreCopyValue",
    "dns_configuration_copy", "nw_path_uses_interface_type", "nw_interface_get_type",
    "getxattr", "listxattr", "posix_spawn", "SecTaskCopyValueForEntitlement", "MGCopyAnswer",
    "getdirentries64", "scandir", "fts_open", "glob", "readdir_r",
    NULL
};

static void ORSuiteHOOK(void) {
    for (int i = 0; kHookSyms[i]; i++) {
        @autoreleasepool {
            const char *sym = kHookSyms[i];
            void *a = dlsym(RTLD_DEFAULT, sym);
            NSString *cid = [NSString stringWithFormat:@"HOOK|sym|%s", sym];
            if (!a) { RTEmit(cid, @"hook", @"dlsym+prologue", RTStr(sym), -1, 0, @"nofn", nil, YES); continue; }
            unsigned char b[16]; memset(b, 0, sizeof b);
            memcpy(b, a, sizeof b);
            NSMutableString *h = [NSMutableString string];
            for (int j = 0; j < 8; j++) [h appendFormat:@"%02x", b[j]];
            uint64_t hh = 1469598103934665603ULL;
            for (int j = 0; j < 16; j++) { hh ^= b[j]; hh *= 1099511628211ULL; }
            RTEmit(cid, @"hook", @"dlsym+prologue", RTStr(sym), 0, 0,
                   [NSString stringWithFormat:@"pro=%@@%@", h, ORHex64(hh)], nil, YES);
        }
    }
}

// GOT-vs-dlsym comparisons (compile with -fno-builtin so &fn yields the GOT slot target)
#define OR_GOT_CMP(fn) do { \
    void *got = (void *)(uintptr_t)(&fn); \
    void *dl = dlsym(RTLD_DEFAULT, #fn); \
    RTEmit([NSString stringWithFormat:@"HOOK|got|%s", #fn], @"hook", @"GOT-vs-dlsym", @#fn, got == dl ? 0 : 1, 0, \
           got == dl ? @"eq=1" : @"eq=0", nil, YES); \
} while (0)

void ORSuiteGOT(void) {
    OR_GOT_CMP(open);
    OR_GOT_CMP(openat);
    OR_GOT_CMP(stat);
    OR_GOT_CMP(lstat);
    OR_GOT_CMP(access);
    OR_GOT_CMP(faccessat);
    OR_GOT_CMP(fopen);
    OR_GOT_CMP(opendir);
    OR_GOT_CMP(readdir);
    OR_GOT_CMP(closedir);
    OR_GOT_CMP(realpath);
    OR_GOT_CMP(readlink);
    OR_GOT_CMP(getattrlist);
    OR_GOT_CMP(getattrlistat);
    OR_GOT_CMP(statfs);
    OR_GOT_CMP(getmntinfo);
    OR_GOT_CMP(getfsstat);
    OR_GOT_CMP(uname);
    OR_GOT_CMP(sysctlbyname);
    OR_GOT_CMP(sysctl);
    OR_GOT_CMP(gethostname);
    OR_GOT_CMP(getifaddrs);
    OR_GOT_CMP(sandbox_check);
    OR_GOT_CMP(csops);
    OR_GOT_CMP(getenv);
    OR_GOT_CMP(ptrace);
    OR_GOT_CMP(fork);
    OR_GOT_CMP(connect);
    OR_GOT_CMP(task_info);
    OR_GOT_CMP(dlopen);
    OR_GOT_CMP(dladdr);
    OR_GOT_CMP(dlsym);
    OR_GOT_CMP(objc_getClassList);
    OR_GOT_CMP(objc_copyClassList);
    OR_GOT_CMP(syscall);
    OR_GOT_CMP(getxattr);
    OR_GOT_CMP(listxattr);
    OR_GOT_CMP(posix_spawn);
    OR_GOT_CMP(host_statistics);
    OR_GOT_CMP(host_statistics64);
    OR_GOT_CMP(host_info);
}

void ORRunRuntimeSuites(void) {
    @try { ORSuiteDYLD(); } @catch (NSException *ex) { RTEmit(@"ERR|dyld", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteVM(); } @catch (NSException *ex) { RTEmit(@"ERR|vm", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteSEC(); } @catch (NSException *ex) { RTEmit(@"ERR|sec", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuitePROC(); } @catch (NSException *ex) { RTEmit(@"ERR|proc", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteOBJC(); } @catch (NSException *ex) { RTEmit(@"ERR|objc", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteHOOK(); } @catch (NSException *ex) { RTEmit(@"ERR|hook", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
    @try { ORSuiteGOT(); } @catch (NSException *ex) { RTEmit(@"ERR|got", @"err", @"exception", @"", -1, 0, [ex reason] ?: @"?", nil, NO); }
}
