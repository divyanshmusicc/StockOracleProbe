#import "OracleCore.h"

@interface Oracle ()
@property (nonatomic, strong) NSMutableData *buf;
@property (nonatomic, assign) NSInteger sinceFlush;
@end

@implementation Oracle

+ (instancetype)shared {
    static Oracle *o = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        o = [Oracle new];
        o.buf = [NSMutableData data];
        o.count = 0;
        o.sinceFlush = 0;
        [o beginNewRun];
    });
    return o;
}

- (void)beginNewRun {
    NSDateFormatter *df = [NSDateFormatter new];
    df.dateFormat = @"yyyyMMdd-HHmmss";
    self.runID = [df stringFromDate:[NSDate date]];
    self.phase = @"p0";
    self.count = 0;
    self.sinceFlush = 0;
    self.buf = [NSMutableData data];
}

- (NSString *)currentFilePath {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"oracle_%@.jsonl", self.runID]];
}

- (void)emit:(NSString *)cid
        cls:(NSString *)cls
        api:(NSString *)api
         in:(id)input
        ret:(long long)ret
        err:(int)err
        val:(NSString *)val
        ext:(NSDictionary *)extra
     strict:(BOOL)strict {
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"id"] = cid ?: @"";
    d[@"ph"] = self.phase ?: @"p0";
    d[@"cls"] = cls ?: @"";
    d[@"api"] = api ?: @"";
    if (input) {
        if ([input isKindOfClass:[NSString class]] || [input isKindOfClass:[NSNumber class]]) d[@"in"] = input;
        else d[@"in"] = [input description];
    }
    d[@"ret"] = @(ret);
    d[@"err"] = @(err);
    if (val) d[@"val"] = val;
    d[@"s"] = strict ? @1 : @0;
    if (extra.count) d[@"x"] = extra;

    NSError *e = nil;
    NSData *j = [NSJSONSerialization dataWithJSONObject:d options:0 error:&e];
    if (!j) return;
    [self.buf appendData:j];
    [self.buf appendBytes:"\n" length:1];
    self.count++;
    self.sinceFlush++;
    if (self.sinceFlush >= 80) [self flush];
}

- (void)flush {
    self.sinceFlush = 0;
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs.length) return;
    NSString *path = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"oracle_%@.jsonl", self.runID]];
    [self.buf writeToFile:path atomically:YES];
    NSString *latest = [docs stringByAppendingPathComponent:@"oracle_latest.jsonl"];
    [self.buf writeToFile:latest atomically:YES];
}

@end

NSString *ORNormPath(NSString *p) {
    if (!p.length) return @"";
    NSArray<NSString *> *parts = [p componentsSeparatedByString:@"/"];
    NSMutableArray<NSString *> *out = [NSMutableArray arrayWithCapacity:parts.count];
    for (NSString *c in parts) {
        if (c.length == 36 &&
            [c characterAtIndex:8] == '-' && [c characterAtIndex:13] == '-' &&
            [c characterAtIndex:18] == '-' && [c characterAtIndex:23] == '-') {
            [out addObject:@"<UUID>"];
        } else {
            [out addObject:c];
        }
    }
    return [out componentsJoinedByString:@"/"];
}

uint64_t ORFNV1a(NSString *s) {
    const char *c = s.UTF8String ?: "";
    uint64_t h = 1469598103934665603ULL;
    while (*c) { h ^= (unsigned char)*c++; h *= 1099511628211ULL; }
    return h;
}

NSString *ORHex64(uint64_t v) {
    return [NSString stringWithFormat:@"%016llx", (unsigned long long)v];
}

void ORProgress(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    void (^cb)(NSString *) = [Oracle shared].onProgress;
    if (cb) cb(msg);
}

NSDictionary *ORListExtra(NSArray<NSString *> *names, NSUInteger cap) {
    NSArray<NSString *> *sorted = [names sortedArrayUsingSelector:@selector(compare:)];
    NSString *joined = [sorted componentsJoinedByString:@"\n"];
    NSArray<NSString *> *shown = sorted;
    if (sorted.count > cap) shown = [sorted subarrayWithRange:NSMakeRange(0, cap)];
    return @{@"d": ORHex64(ORFNV1a(joined)), @"n": @(sorted.count), @"names": shown};
}
