#import "OracleVC.h"
#import "OracleCore.h"
#import "OracleSuites.h"

@interface OracleVC ()
@property (nonatomic, strong) UITextView *tv;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) UIButton *btn;
@property (nonatomic, strong) NSMutableArray<NSString *> *lines;
@property (nonatomic, strong) dispatch_queue_t subQ;
@property (nonatomic, assign) BOOL started;
@property (nonatomic, assign) BOOL running;
@property (nonatomic, assign) BOOL p0Done;
- (void)logLine:(NSString *)line;
- (void)runTapped;
- (void)startRun;
- (void)onBg;
- (void)onFg;
@end

@implementation OracleVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithWhite:0.06 alpha:1];
    _lines = [NSMutableArray array];
    _subQ = dispatch_queue_create("oracle.late", DISPATCH_QUEUE_SERIAL);

    _status = [[UILabel alloc] init];
    _status.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightMedium];
    _status.textColor = [UIColor colorWithWhite:0.88 alpha:1];
    _status.numberOfLines = 0;

    _tv = [[UITextView alloc] init];
    _tv.editable = NO;
    _tv.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    _tv.textColor = [UIColor colorWithWhite:0.82 alpha:1];
    _tv.backgroundColor = [UIColor colorWithWhite:0.10 alpha:1];
    _tv.layer.cornerRadius = 8;
    _tv.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);

    _btn = [UIButton buttonWithType:UIButtonTypeSystem];
    [_btn setTitle:@"Run Probe Again" forState:UIControlStateNormal];
    _btn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightSemibold];
    _btn.backgroundColor = [UIColor colorWithRed:0.20 green:0.50 blue:0.95 alpha:1.0];
    [_btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    _btn.layer.cornerRadius = 10;
    [_btn addTarget:self action:@selector(runTapped) forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:_status];
    [self.view addSubview:_tv];
    [self.view addSubview:_btn];

    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(onBg) name:UIApplicationDidEnterBackgroundNotification object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(onFg) name:UIApplicationWillEnterForegroundNotification object:nil];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width;
    CGFloat h = self.view.bounds.size.height;
    CGFloat top = self.view.safeAreaInsets.top + 8;
    CGFloat bottom = self.view.safeAreaInsets.bottom + 8;
    _status.frame = CGRectMake(14, top, w - 28, 56);
    _btn.frame = CGRectMake(14, h - bottom - 46, w - 28, 46);
    _tv.frame = CGRectMake(14, top + 62, w - 28, _btn.frame.origin.y - 8 - (top + 62));
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!self.started) {
        self.started = YES;
        [self startRun];
    }
}

- (void)logLine:(NSString *)line {
    NSDateFormatter *df = [NSDateFormatter new];
    df.dateFormat = @"HH:mm:ss";
    NSString *l = [NSString stringWithFormat:@"%@ %@", [df stringFromDate:[NSDate date]], line];
    [self.lines addObject:l];
    if (self.lines.count > 400) [self.lines removeObjectAtIndex:0];
    self.tv.text = [self.lines componentsJoinedByString:@"\n"];
    if (self.tv.text.length > 0) [self.tv scrollRangeToVisible:NSMakeRange(self.tv.text.length - 1, 1)];
    self.status.text = [NSString stringWithFormat:@"records: %ld   running: %@\nfile: oracle_%@.jsonl",
                        (long)[Oracle shared].count, self.running ? @"yes" : @"no", [Oracle shared].runID];
}

- (void)runTapped {
    if (self.running) return;
    [self startRun];
}

- (void)startRun {
    if (self.running) return;
    self.running = YES;
    self.p0Done = NO;
    [self.lines removeAllObjects];
    self.tv.text = @"";
    Oracle *o = [Oracle shared];
    [o beginNewRun];
    o.hostView = self.view;
    [UIApplication sharedApplication].idleTimerDisabled = YES;
    __weak OracleVC *weakSelf = self;
    o.onProgress = ^(NSString *line) {
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf logLine:line]; });
    };
    dispatch_queue_t subQ = self.subQ;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        ORRunMainPhase();
        [o flush];
        self.p0Done = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), subQ, ^{
            if (self.running) ORRunLateSubset(@"p5");
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)), subQ, ^{
                if (self.running) ORRunLateSubset(@"p30");
                [o flush];
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.running = NO;
                    [UIApplication sharedApplication].idleTimerDisabled = NO;
                    [self logLine:[NSString stringWithFormat:@"ALL DONE: oracle_%@.jsonl (%ld records)", o.runID, (long)o.count]];
                });
            });
        });
    });
}

- (void)onBg {
    if (!self.p0Done || self.running) return;
    dispatch_sync(self.subQ, ^{ ORRunLateSubset(@"bg"); });
}

- (void)onFg {
    if (!self.p0Done) return;
    dispatch_sync(self.subQ, ^{ ORRunLateSubset(@"fg"); });
}

@end
