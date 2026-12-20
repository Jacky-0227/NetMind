#import <UIKit/UIKit.h>

typedef void (^Reply)(NSDictionary *data, NSString *error);

@interface Gateway : NSObject <NSURLSessionDelegate>
@property(nonatomic, copy) NSString *host;
@property(nonatomic, readonly) BOOL paired;
@property(nonatomic, readonly) NSString *pinnedFingerprint;
+ (instancetype)shared;
- (void)pair:(NSString *)tokenOrURI address:(NSString *)host reply:(Reply)reply;
- (void)forget;
- (void)call:(NSString *)method args:(NSDictionary *)args reply:(Reply)reply;
@end
