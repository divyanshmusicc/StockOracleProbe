#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface Oracle : NSObject
@property (nonatomic, copy) NSString *runID;
@property (nonatomic, copy) NSString *phase;
@property (nonatomic, assign) NSInteger count;
@property (nonatomic, weak, nullable) UIView *hostView;
@property (nonatomic, copy, nullable) void (^onProgress)(NSString *line);

+ (instancetype)shared;
- (void)beginNewRun;
- (void)emit:(NSString *)cid
        cls:(NSString *)cls
        api:(NSString *)api
         in:(nullable id)input
        ret:(long long)ret
        err:(int)err
        val:(nullable NSString *)val
        ext:(nullable NSDictionary *)extra
     strict:(BOOL)strict;
- (void)flush;
- (NSString *)currentFilePath;
@end

NSString *ORNormPath(NSString * _Nullable p);
NSString *ORHex64(uint64_t v);
uint64_t ORFNV1a(NSString *s);
void ORProgress(NSString *fmt, ...);
NSDictionary *ORListExtra(NSArray<NSString *> *names, NSUInteger cap);

NS_ASSUME_NONNULL_END
