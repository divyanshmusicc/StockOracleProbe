// OracleSuitesEnv.m - environment, fork/exec, LaunchServices, network, WKWebView timing + runner.
#import "OracleCore.h"
#import "OracleSuites.h"
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <WebKit/WebKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <spawn.h>
#import <sys/wait.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <net/if.h>
#import <net/if_dl.h>
#import <ifaddrs.h>
#import <sys/select.h>
#import <fcntl.h>
#import <unistd.h>
#import <dlfcn.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <math.h>
#import <crt_externs.h>

extern char **environ;
extern int ptrace(int _request, pid_t _pid, caddr_t _addr, int _data);

extern void ORRunFSSuites(void);
extern void ORRunSysSuites(void);
extern void ORRunRuntimeSuites(void);
extern void ORRunV2Suites(void);
extern void ORSuiteOBJC2(void);
extern void ORSuiteMEMSTR(void);
extern void ORSuiteDYLD(void);
extern void ORSuitePROC(void);

static void ENEmit(NSString *cid, NSString *cls, NSString *api, id input,
                   long long ret, int err, NSString *val, NSDictionary *ext, BOOL strict) {
    [[Oracle shared] emit:cid cls:cls api:api in:input ret:ret err:err val:val ext:ext strict:strict];
}

static NSString *ENStr(const char *s) {
    if (!s) return @"(null)";
    NSString *r = [NSString stringWithUTF8String:s];
    return r ?: @"(nonutf8)";
}

// ===========================================================================
// ENV
// ===========================================================================
static BOOL ENEnvKeySuspicious(NSString *k) {
    return [k hasPrefix:@"DYLD_"] || [k hasPrefix:@"JB_"] || [k hasPrefix:@"PHANTOM_"] ||
           [k hasPrefix:@"CRANE_"] || [k isEqualToString:@"_MSSafeMode"];
}

void ORSuiteENV(void) {
    char **env = *_NSGetEnviron();
    NSMutableArray<NSString *> *keys = [NSMutableArray array];
    NSMutableArray<NSString *> *susp = [NSMutableArray array];
    int n = 0;
    if (env) {
        for (char **p = env; *p; p++) {
            n++;
            NSString *e = ENStr(*p);
            NSRange r = [e rangeOfString:@"="];
            NSString *k = (r.location != NSNotFound) ? [e substringToIndex:r.location] : e;
            [keys addObject:k];
            if (ENEnvKeySuspicious(k)) [susp addObject:k];
        }
    }
    NSArray<NSString *> *sorted = [keys sortedArrayUsingSelector:@selector(compare:)];
    [susp sortUsingSelector:@selector(compare:)];
    ENEmit(@"ENV|environ", @"env", @"*_NSGetEnviron()", @"self", n, 0,
           [NSString stringWithFormat:@"n=%d,d=%@,susp=%lu", n, ORHex64(ORFNV1a([sorted componentsJoinedByString:@"\n"])), (unsigned long)susp.count],
           @{@"keys": sorted.count > 150 ? [sorted subarrayWithRange:NSMakeRange(0, 150)] : sorted, @"suspicious": susp}, YES);

    NSArray<NSString *> *gk = @[@"DYLD_INSERT_LIBRARIES", @"DYLD_LIBRARY_PATH", @"DYLD_FRAMEWORK_PATH",
                                @"DYLD_PRINT_LIBRARIES", @"JB_ROOT_PATH", @"JB_PINFO_FLAGS", @"JB_TWEAKLOADER_PATH",
                                @"JB_DEBUG_DYLIB", @"JB_DEBUG_SERVER", @"_MSSafeMode",
                                @"PHANTOM_CONTAINER_IDENTIFIER", @"PHANTOM_HOST_BUNDLE", @"PHANTOM_HOST_CONTAINER",
                                @"CRANE_CONTAINER_IDENTIFIER", @"HOME", @"TMPDIR", @"CFFIXED_USER_HOME"];
    for (NSString *k in gk) {
        @autoreleasepool {
            const char *v = getenv(k.UTF8String);
            NSString *val = @"unset";
            if (v) {
                NSString *s = ENStr(v);
                val = ([k isEqualToString:@"HOME"] || [k isEqualToString:@"TMPDIR"] || [k isEqualToString:@"CFFIXED_USER_HOME"])
                      ? [@"=" stringByAppendingString:ORNormPath(s)] : @"set";
            }
            ENEmit([NSString stringWithFormat:@"ENV|getenv|%@", k], @"env", @"getenv", k, v ? 1 : 0, 0, val, nil, YES);
        }
    }
    NSDictionary<NSString *, NSString *> *ne = NSProcessInfo.processInfo.environment;
    NSArray<NSString *> *neKeys = [ne.allKeys sortedArrayUsingSelector:@selector(compare:)];
    ENEmit(@"ENV|nsenv", @"env", @"NSProcessInfo.environment", @"self", (long long)neKeys.count, 0,
           [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)neKeys.count, ORHex64(ORFNV1a([neKeys componentsJoinedByString:@"\n"]))],
           @{@"keys": neKeys.count > 150 ? [neKeys subarrayWithRange:NSMakeRange(0, 150)] : neKeys}, YES);
}

// ===========================================================================
// FORK / spawn / ptrace
// ===========================================================================
void ORSuiteFORK(void) {
    // direct fork
    errno = 0;
    pid_t r = fork();
    if (r == 0) _exit(0);
    int e = errno;
    ENEmit(@"FORK|direct", @"fork", @"fork()", @"-", r, r > 0 ? 0 : e, r > 0 ? @"child" : @"fail", nil, YES);

    // dlsym(RTLD_DEFAULT, "fork") then call (IOSSecuritySuite-style)
    {
        void *fp = dlsym(RTLD_DEFAULT, "fork");
        if (fp) {
            typedef pid_t (*FFn)(void);
            FFn f = (FFn)fp;
            errno = 0;
            pid_t r2 = f();
            if (r2 == 0) _exit(0);
            int e2 = errno;
            ENEmit(@"FORK|dlsym", @"fork", @"dlsym(fork)()", @"-", r2, r2 > 0 ? 0 : e2, r2 > 0 ? @"child" : @"fail", nil, YES);
        } else {
            ENEmit(@"FORK|dlsym", @"fork", @"dlsym(fork)()", @"-", -1, 0, @"nofn", nil, YES);
        }
    }
    // posix_spawn of /bin/sh
    {
        pid_t pid = 0;
        char *argv[] = {(char *)"sh", (char *)"-c", (char *)"exit 0", NULL};
        errno = 0;
        int rr = posix_spawn(&pid, "/bin/sh", NULL, NULL, argv, environ);
        int ee = errno;
        int st = -1;
        if (rr == 0) { waitpid(pid, &st, 0); }
        ENEmit(@"FORK|posix_spawn", @"fork", @"posix_spawn(/bin/sh)", @"/bin/sh", rr, rr == 0 ? 0 : ee,
               rr == 0 ? [NSString stringWithFormat:@"spawned,st=%d", st] : @"fail", nil, YES);
    }
    // system (unavailable directly on iOS; call through dlsym like a detector would)
    {
        int (*sysfn)(const char *) = (int (*)(const char *))dlsym(RTLD_DEFAULT, "system");
        if (sysfn) {
            errno = 0;
            int rr = sysfn("exit 0");
            int ee = errno;
            ENEmit(@"FORK|system", @"fork", @"dlsym(system)(exit 0)", @"exit 0", rr, rr == 0 ? 0 : ee,
                   rr == 0 ? @"ok" : [NSString stringWithFormat:@"ret=%d", rr], nil, YES);
        } else {
            ENEmit(@"FORK|system", @"fork", @"dlsym(system)(exit 0)", @"exit 0", -1, 0, @"nofn", nil, YES);
        }
    }
    // popen
    {
        errno = 0;
        FILE *f = popen("exit 0", "r");
        int ee = errno;
        if (f) pclose(f);
        ENEmit(@"FORK|popen", @"fork", @"popen(exit 0)", @"exit 0", f ? 0 : -1, f ? 0 : ee, f ? @"ok" : @"fail", nil, YES);
    }
    // ptrace(PT_DENY_ATTACH, 0, 0, 0)
    {
        errno = 0;
        int rr = ptrace(31 /*PT_DENY_ATTACH*/, 0, (caddr_t)0, 0);
        int ee = errno;
        ENEmit(@"FORK|ptrace.deny", @"fork", @"ptrace(PT_DENY_ATTACH)", @"self", rr, rr == 0 ? 0 : ee, rr == 0 ? @"ok" : @"fail", nil, YES);
    }
}

// ===========================================================================
// LS - URL schemes + LSApplicationWorkspace
// ===========================================================================
static NSArray<NSString *> *ENBundleIDs(NSArray *arr) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (id px in arr) {
        NSString *bid = nil;
        @try {
            if ([px isKindOfClass:[NSString class]]) bid = (NSString *)px;
            else if ([px respondsToSelector:sel_registerName("bundleIdentifier")])
                bid = ((id (*)(id, SEL))objc_msgSend)(px, sel_registerName("bundleIdentifier"));
            if (![bid isKindOfClass:[NSString class]]) bid = nil;
        } @catch (...) {}
        if (bid.length) [out addObject:bid];
    }
    [out sortUsingSelector:@selector(compare:)];
    return out;
}

static void ENLSWork(void) {
    UIApplication *app = UIApplication.sharedApplication;
    NSArray<NSString *> *schemes = @[@"undecimus://", @"sileo://", @"zbra://", @"filza://", @"dopamine://",
                                     @"palera1n://", @"cydia://", @"installer://", @"apt-repo://", @"activator://",
                                     @"sileo2://", @"https://", @"zzz-no-such-scheme-zzz://"];
    for (NSString *s in schemes) {
        @autoreleasepool {
            NSURL *u = [NSURL URLWithString:s];
            BOOL b = (u && app) ? [app canOpenURL:u] : NO;
            ENEmit([NSString stringWithFormat:@"LS|canOpen|%@", s], @"ls", @"UIApplication.canOpenURL", s, b ? 1 : 0, 0, b ? @"yes" : @"no", nil, YES);
        }
    }

    NSArray<NSString *> *dls = @[@"/System/Library/Frameworks/CoreServices.framework/CoreServices",
                                 @"/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices",
                                 @"/System/Library/Frameworks/CoreServices.framework/Frameworks/MobileCoreServices.framework/MobileCoreServices"];
    NSMutableArray<NSString *> *loaded = [NSMutableArray array];
    for (NSString *p in dls) {
        @autoreleasepool {
            void *h = dlopen(p.UTF8String, RTLD_LAZY);
            if (h) [loaded addObject:[p lastPathComponent]];
        }
    }
    ENEmit(@"LS|dlopen.count", @"ls", @"dlopen(LaunchServices paths)", @"-", (long long)loaded.count, 0,
           [NSString stringWithFormat:@"n=%lu,%@", (unsigned long)loaded.count, [loaded componentsJoinedByString:@","]], nil, NO);

    Class wsc = NSClassFromString(@"LSApplicationWorkspace");
    id ws = nil;
    if (wsc && [wsc respondsToSelector:sel_registerName("defaultWorkspace")]) {
        ws = ((id (*)(id, SEL))objc_msgSend)(wsc, sel_registerName("defaultWorkspace"));
    }
    ENEmit(@"LS|workspace", @"ls", @"LSApplicationWorkspace.defaultWorkspace", @"-", ws ? 1 : 0, 0, ws ? @"ok" : @"nil", nil, YES);
    if (ws) {
        SEL sAll = sel_registerName("allInstalledApplications");
        if ([ws respondsToSelector:sAll]) {
            NSArray *arr = nil;
            @try { arr = ((id (*)(id, SEL))objc_msgSend)(ws, sAll); } @catch (...) {}
            NSArray<NSString *> *ids = arr ? ENBundleIDs(arr) : @[];
            ENEmit(@"LS|allInstalled", @"ls", @"allInstalledApplications", @"-", (long long)ids.count, 0,
                   [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)ids.count, ORHex64(ORFNV1a([ids componentsJoinedByString:@"\n"]))],
                   @{@"ids": ids.count > 500 ? [ids subarrayWithRange:NSMakeRange(0, 500)] : ids}, YES);
        } else {
            ENEmit(@"LS|allInstalled", @"ls", @"allInstalledApplications", @"-", -1, 0, @"nosel", nil, YES);
        }
        SEL sInst = sel_registerName("installedApplications");
        if ([ws respondsToSelector:sInst]) {
            NSArray *arr = nil;
            @try { arr = ((id (*)(id, SEL))objc_msgSend)(ws, sInst); } @catch (...) {}
            NSArray<NSString *> *ids = arr ? ENBundleIDs(arr) : @[];
            ENEmit(@"LS|installed", @"ls", @"installedApplications", @"-", (long long)ids.count, 0,
                   [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)ids.count, ORHex64(ORFNV1a([ids componentsJoinedByString:@"\n"]))],
                   @{@"ids": ids.count > 500 ? [ids subarrayWithRange:NSMakeRange(0, 500)] : ids}, YES);
        }
        SEL sPlug = sel_registerName("installedPlugins");
        if ([ws respondsToSelector:sPlug]) {
            NSArray *arr = nil;
            @try { arr = ((id (*)(id, SEL))objc_msgSend)(ws, sPlug); } @catch (...) {}
            NSArray<NSString *> *ids = arr ? ENBundleIDs(arr) : @[];
            ENEmit(@"LS|installedPlugins", @"ls", @"installedPlugins", @"-", (long long)ids.count, 0,
                   [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)ids.count, ORHex64(ORFNV1a([ids componentsJoinedByString:@"\n"]))],
                   @{@"ids": ids.count > 500 ? [ids subarrayWithRange:NSMakeRange(0, 500)] : ids}, YES);
        }
        NSArray<NSString *> *testURLs = @[@"cydia://", @"sileo://", @"filza://", @"zbra://", @"dopamine://", @"undecimus://"];
        SEL sAppsURL = sel_registerName("applicationsAvailableForOpeningURL:");
        SEL sAppForURL = sel_registerName("applicationForURL:");
        for (NSString *us in testURLs) {
            @autoreleasepool {
                NSURL *u = [NSURL URLWithString:us];
                if (!u) continue;
                if ([ws respondsToSelector:sAppsURL]) {
                    NSArray *arr = nil;
                    @try { arr = ((id (*)(id, SEL, id))objc_msgSend)(ws, sAppsURL, u); } @catch (...) {}
                    NSArray<NSString *> *ids = (arr && [arr isKindOfClass:[NSArray class]]) ? ENBundleIDs(arr) : @[];
                    ENEmit([NSString stringWithFormat:@"LS|appsForURL|%@", us], @"ls", @"applicationsAvailableForOpeningURL:", us,
                           (long long)ids.count, 0, ids.count ? [ids componentsJoinedByString:@","] : @"none", nil, YES);
                }
                if ([ws respondsToSelector:sAppForURL]) {
                    id one = nil;
                    @try { one = ((id (*)(id, SEL, id))objc_msgSend)(ws, sAppForURL, u); } @catch (...) {}
                    NSArray<NSString *> *ids = one ? ENBundleIDs(@[one]) : @[];
                    ENEmit([NSString stringWithFormat:@"LS|appForURL|%@", us], @"ls", @"applicationForURL:", us,
                           (long long)ids.count, 0, ids.count ? ids.firstObject : @"none", nil, YES);
                }
            }
        }
    }
}

void ORSuiteLS(void) {
    if ([NSThread isMainThread]) ENLSWork();
    else dispatch_sync(dispatch_get_main_queue(), ^{ ENLSWork(); });
}

// ===========================================================================
// NET - interfaces, CaptiveNetwork, proxy settings, loopback port scan
// ===========================================================================
static void ENPortScan(void) {
    NSMutableArray<NSNumber *> *openPorts = [NSMutableArray array];
    for (int port = 1; port <= 65535; port++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) continue;
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_len = sizeof a;
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int r = connect(s, (struct sockaddr *)&a, sizeof a);
        int isOpen = 0;
        if (r == 0) {
            isOpen = 1;
        } else if (errno == EINPROGRESS) {
            fd_set w; FD_ZERO(&w); FD_SET(s, &w);
            struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 15000;
            int sr = select(s + 1, NULL, &w, NULL, &tv);
            if (sr > 0) {
                int soerr = 0; socklen_t sl = sizeof soerr;
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) isOpen = 1;
            }
        }
        close(s);
        if (isOpen) [openPorts addObject:@(port)];
    }
    NSMutableArray<NSString *> *ps = [NSMutableArray array];
    for (NSNumber *p in openPorts) [ps addObject:p.stringValue];
    ENEmit(@"NET|loScan", @"net", @"connect(127.0.0.1:1..65535)", @"loopback", (long long)openPorts.count, 0,
           [NSString stringWithFormat:@"open=[%@]", [ps componentsJoinedByString:@","]], nil, YES);
}

void ORSuiteNET(void) {
    // getifaddrs
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0 && ifa) {
        NSMutableArray<NSString *> *entries = [NSMutableArray array];
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_name || !p->ifa_addr) continue;
            int fam = p->ifa_addr->sa_family;
            if (fam == AF_INET) {
                char b[INET_ADDRSTRLEN]; b[0] = 0;
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
                inet_ntop(AF_INET, &sin->sin_addr, b, sizeof b);
                [entries addObject:[NSString stringWithFormat:@"%@|flags=%x|v4=%s", ENStr(p->ifa_name), p->ifa_flags, b]];
            } else if (fam == AF_LINK) {
                struct sockaddr_dl *dl = (struct sockaddr_dl *)p->ifa_addr;
                if (dl->sdl_alen == 6) {
                    unsigned char *m = (unsigned char *)LLADDR(dl);
                    [entries addObject:[NSString stringWithFormat:@"%@|flags=%x|mac=%02x:%02x:%02x:%02x:%02x:%02x",
                                          ENStr(p->ifa_name), p->ifa_flags, m[0], m[1], m[2], m[3], m[4], m[5]]];
                }
            }
        }
        freeifaddrs(ifa);
        [entries sortUsingSelector:@selector(compare:)];
        ENEmit(@"NET|ifaddrs", @"net", @"getifaddrs", @"all", (long long)entries.count, 0,
               [NSString stringWithFormat:@"n=%lu,d=%@", (unsigned long)entries.count, ORHex64(ORFNV1a([entries componentsJoinedByString:@"\n"]))],
               @{@"entries": entries.count > 80 ? [entries subarrayWithRange:NSMakeRange(0, 80)] : entries}, NO);
    } else {
        ENEmit(@"NET|ifaddrs", @"net", @"getifaddrs", @"all", -1, errno, @"fail", nil, NO);
    }

    // CaptiveNetwork
    void *cap = dlopen("/System/Library/Frameworks/CaptiveNetwork.framework/CaptiveNetwork", RTLD_LAZY);
    CFArrayRef (*cnSupp)(void) = cap ? (CFArrayRef (*)(void))dlsym(cap, "CNCopySupportedInterfaces") : NULL;
    CFDictionaryRef (*cnInfo)(CFStringRef) = cap ? (CFDictionaryRef (*)(CFStringRef))dlsym(cap, "CNCopyCurrentNetworkInfo") : NULL;
    if (cnSupp) {
        CFArrayRef a = cnSupp();
        NSMutableArray<NSString *> *l = [NSMutableArray array];
        if (a) {
            NSArray *nsa = (__bridge NSArray *)a;
            for (id x in nsa) [l addObject:[x description] ?: @"?"];
            CFRelease(a);
        }
        [l sortUsingSelector:@selector(compare:)];
        ENEmit(@"NET|cnSupp", @"net", @"CNCopySupportedInterfaces", @"-", (long long)l.count, 0,
               [NSString stringWithFormat:@"n=%lu,[%@]", (unsigned long)l.count, [l componentsJoinedByString:@","]], nil, NO);
    } else {
        ENEmit(@"NET|cnSupp", @"net", @"CNCopySupportedInterfaces", @"-", -1, 0, @"nofn", nil, NO);
    }
    if (cnInfo) {
        CFDictionaryRef d = cnInfo(CFSTR("en0"));
        if (d) {
            NSDictionary *dd = (__bridge NSDictionary *)d;
            NSArray<NSString *> *ks = [dd.allKeys sortedArrayUsingSelector:@selector(compare:)];
            NSMutableArray<NSString *> *kss = [NSMutableArray array];
            for (id k in ks) [kss addObject:[k description] ?: @"?"];
            ENEmit(@"NET|cnInfo.en0", @"net", @"CNCopyCurrentNetworkInfo(en0)", @"en0", (long long)dd.count, 0,
                   [kss componentsJoinedByString:@","], nil, NO);
            CFRelease(d);
        } else {
            ENEmit(@"NET|cnInfo.en0", @"net", @"CNCopyCurrentNetworkInfo(en0)", @"en0", 0, 0, @"nil", nil, NO);
        }
    } else {
        ENEmit(@"NET|cnInfo.en0", @"net", @"CNCopyCurrentNetworkInfo(en0)", @"en0", -1, 0, @"nofn", nil, NO);
    }

    // CFNetwork proxy settings
    void *cfn = dlopen("/System/Library/Frameworks/CFNetwork.framework/CFNetwork", RTLD_LAZY);
    CFDictionaryRef (*proxyFn)(void) = cfn ? (CFDictionaryRef (*)(void))dlsym(cfn, "CFNetworkCopySystemProxySettings") : NULL;
    if (proxyFn) {
        CFDictionaryRef d = proxyFn();
        if (d) {
            NSDictionary *dd = (__bridge NSDictionary *)d;
            NSArray<NSString *> *ks = [dd.allKeys sortedArrayUsingSelector:@selector(compare:)];
            NSMutableArray<NSString *> *kss = [NSMutableArray array];
            for (id k in ks) [kss addObject:[k description] ?: @"?"];
            NSArray<NSString *> *scoped = @[];
            id sc = dd[@"__SCOPED__"];
            if ([sc isKindOfClass:[NSDictionary class]]) {
                scoped = [((NSDictionary *)sc).allKeys sortedArrayUsingSelector:@selector(compare:)];
            }
            NSMutableArray<NSString *> *scs = [NSMutableArray array];
            for (id k in scoped) [scs addObject:[k description] ?: @"?"];
            ENEmit(@"NET|proxy", @"net", @"CFNetworkCopySystemProxySettings", @"-", (long long)dd.count, 0,
                   [NSString stringWithFormat:@"keys=%@", [kss componentsJoinedByString:@","]],
                   @{@"scoped": scs}, NO);
            CFRelease(d);
        } else {
            ENEmit(@"NET|proxy", @"net", @"CFNetworkCopySystemProxySettings", @"-", 0, 0, @"nil", nil, NO);
        }
    } else {
        ENEmit(@"NET|proxy", @"net", @"CFNetworkCopySystemProxySettings", @"-", -1, 0, @"nofn", nil, NO);
    }

    ENPortScan();
}

// ===========================================================================
// WEB - WKWebView load timing (same HTML as Talsec's RootHide timing probe)
// ===========================================================================
@interface ORWebTiming : NSObject <WKNavigationDelegate>
@property (nonatomic, copy) void (^done)(NSArray<NSNumber *> *times, NSString *err);
@property (nonatomic, strong) WKWebView *web;
@property (nonatomic, assign) CFTimeInterval t0;
@property (nonatomic, assign) NSInteger idx;
@property (nonatomic, strong) NSMutableArray<NSNumber *> *times;
@end

@implementation ORWebTiming

- (void)startInView:(UIView *)view {
    self.times = [NSMutableArray array];
    self.idx = 0;
    WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
    self.web = [[WKWebView alloc] initWithFrame:CGRectMake(0, 0, 4, 4) configuration:cfg];
    self.web.navigationDelegate = self;
    if (view) [view addSubview:self.web];
    [self loadNext];
}

- (void)loadNext {
    if (self.idx >= 3) {
        void (^cb)(NSArray<NSNumber *> *, NSString *) = self.done;
        self.done = nil;
        if (cb) cb([self.times copy], nil);
        return;
    }
    self.t0 = CACurrentMediaTime();
    [self.web loadHTMLString:@"<html><body>RootHide WebContent timing feature check</body></html>" baseURL:nil];
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    double ms = (CACurrentMediaTime() - self.t0) * 1000.0;
    long long v = (long long)llround(ms);
    [self.times addObject:@(v)];
    self.idx++;
    [self loadNext];
}

- (void)finishErr:(NSString *)err {
    void (^cb)(NSArray<NSNumber *> *, NSString *) = self.done;
    self.done = nil;
    if (cb) cb([self.times copy], err);
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    [self finishErr:[NSString stringWithFormat:@"fail:%ld", (long)error.code]];
}
- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation withError:(NSError *)error {
    [self finishErr:[NSString stringWithFormat:@"provfail:%ld", (long)error.code]];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView {
    [self finishErr:@"terminated"];
}

@end

static ORWebTiming *sWebProbe = nil;

void ORSuiteWEB(void) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSArray<NSNumber *> *times = nil;
    __block NSString *err = nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        sWebProbe = [ORWebTiming new];
        sWebProbe.done = ^(NSArray<NSNumber *> *t, NSString *e) {
            times = t; err = e;
            dispatch_semaphore_signal(sem);
        };
        [sWebProbe startInView:[Oracle shared].hostView];
    });
    long w = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)));
    if (w != 0) ENEmit(@"WEB|timing", @"web", @"WKWebView.loadHTMLString", @"-", -1, 0, @"timeout", nil, NO);
    else if (err) ENEmit(@"WEB|timing", @"web", @"WKWebView.loadHTMLString", @"-", -1, 0, err, nil, NO);
    else {
        NSMutableArray<NSString *> *ss = [NSMutableArray array];
        for (NSNumber *n in times) [ss addObject:n.stringValue];
        ENEmit(@"WEB|timing", @"web", @"WKWebView.loadHTMLString", @"-", 0, 0,
               [NSString stringWithFormat:@"ms=%@", [ss componentsJoinedByString:@","]], nil, NO);
    }
}

// ===========================================================================
// Runner
// ===========================================================================
void ORRunMainPhase(void) {
    Oracle *o = [Oracle shared];
    ORProgress(@"p0: memstr");
    @try { ORSuiteMEMSTR(); } @catch (NSException *ex) { ENEmit(@"ERR|memstr", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    ORProgress(@"p0: info + sysctl");
    ORRunSysSuites();
    ORProgress(@"p0: fs + dir + mnt");
    ORRunFSSuites();
    ORProgress(@"p0: dyld + vm + sec + proc + objc + hook");
    ORRunRuntimeSuites();
    ORProgress(@"p0: v2 suites (trap/jbsym/dlopen/rawsvc/sec2/mixed)");
    ORRunV2Suites();
    ORProgress(@"p0: env");
    @try { ORSuiteENV(); } @catch (NSException *ex) { ENEmit(@"ERR|env", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    ORProgress(@"p0: fork/exec");
    @try { ORSuiteFORK(); } @catch (NSException *ex) { ENEmit(@"ERR|fork", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    ORProgress(@"p0: launch services");
    @try { ORSuiteLS(); } @catch (NSException *ex) { ENEmit(@"ERR|ls", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    ORProgress(@"p0: net + loopback port scan");
    @try { ORSuiteNET(); } @catch (NSException *ex) { ENEmit(@"ERR|net", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    ORProgress(@"p0: webview timing");
    @try { ORSuiteWEB(); } @catch (NSException *ex) { ENEmit(@"ERR|web", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    [o flush];
    ORProgress(@"p0: objc2 (dyld private)");
    @try { ORSuiteOBJC2(); } @catch (NSException *ex) { ENEmit(@"ERR|objc2", @"err", @"exception", @"", -1, 0, ex.reason ?: @"?", nil, NO); }
    [o flush];
    ORProgress(@"p0: done, %ld records", (long)o.count);
}

void ORRunLateSubset(NSString *phase) {
    [Oracle shared].phase = phase;
    ORProgress(@"%@: subset (dyld/proc/env)", phase);
    @try { ORSuiteDYLD(); } @catch (NSException *ex) {}
    @try { ORSuitePROC(); } @catch (NSException *ex) {}
    @try { ORSuiteENV(); } @catch (NSException *ex) {}
    [[Oracle shared] flush];
    ORProgress(@"%@: done, %ld records", phase, (long)[Oracle shared].count);
}
