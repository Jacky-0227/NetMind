#import "Gateway.h"
#import "Lang.h"
#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>

static NSString *const kNMHostKey = @"gateway_host";
static NSString *const kNMPinnedFPKey = @"gateway_cert_sha256";

static NSMutableDictionary *query(void) {
  return [@{
    (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
    (__bridge id)kSecAttrService : @"io.github.netmind.mobile",
    (__bridge id)kSecAttrAccount : @"netmind-mobile"
  } mutableCopy];
}

static NSString *readKey(void) {
  NSMutableDictionary *q = query();
  q[(__bridge id)kSecReturnData] = @YES;
  CFTypeRef result = NULL;
  if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &result) != errSecSuccess)
    return nil;
  return [[NSString alloc] initWithData:CFBridgingRelease(result)
                               encoding:NSUTF8StringEncoding];
}

static BOOL isValidLocalHost(NSString *host) {
  if (!host.length || host.length > 128)
    return NO;
  if ([host containsString:@"/"] || [host containsString:@"@"] ||
      [host containsString:@" "] || [host containsString:@":"])
    return NO;
  if ([host hasPrefix:@"192.168."] || [host hasPrefix:@"10."] ||
      [host hasSuffix:@".lan"] || [host hasSuffix:@".local"] ||
      [host isEqualToString:@"openwrt"])
    return YES;
  if ([host hasPrefix:@"172."]) {
    NSArray *parts = [host componentsSeparatedByString:@"."];
    if (parts.count == 4) {
      NSInteger second = [parts[1] integerValue];
      return second >= 16 && second <= 31;
    }
  }
  return NO;
}

static BOOL isValidHex64(NSString *s) {
  if (s.length != 64)
    return NO;
  NSCharacterSet *nonHex = [[NSCharacterSet
      characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet];
  return [s rangeOfCharacterFromSet:nonHex].location == NSNotFound;
}

@implementation Gateway {
  NSURLSession *_session;
  NSString *_sid;
  BOOL _tofuPending;
  NSString *_pendingPin;
  NSString *_capturedPin;
}

+ (instancetype)shared {
  static Gateway *g;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    g = [Gateway new];
  });
  return g;
}

- (instancetype)init {
  if ((self = [super init])) {
    _host = [[NSUserDefaults standardUserDefaults] stringForKey:kNMHostKey]
                ?: @"192.168.1.1";
    NSURLSessionConfiguration *c =
        NSURLSessionConfiguration.ephemeralSessionConfiguration;
    c.timeoutIntervalForRequest = 12;
    c.URLCache = nil;
    c.HTTPCookieStorage = nil;
    c.URLCredentialStorage = nil;
    _session =
        [NSURLSession sessionWithConfiguration:c
                                      delegate:self
                                 delegateQueue:NSOperationQueue.mainQueue];
  }
  return self;
}

- (BOOL)paired {
  return readKey().length > 0;
}

- (NSString *)pinnedFingerprint {
  return [[NSUserDefaults standardUserDefaults] stringForKey:kNMPinnedFPKey] ?: @"";
}

- (void)forget {
  SecItemDelete((__bridge CFDictionaryRef)query());
  [[NSUserDefaults standardUserDefaults] removeObjectForKey:kNMPinnedFPKey];
  _sid = nil;
  _pendingPin = nil;
  _capturedPin = nil;
  _tofuPending = NO;
}

- (void)URLSession:(NSURLSession *)session
                          task:(NSURLSessionTask *)task
    willPerformHTTPRedirection:(NSURLResponse *)response
                    newRequest:(NSURLRequest *)request
             completionHandler:(void (^)(NSURLRequest *))done {
  done(nil);
}

- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition,
                                  NSURLCredential *))done {
  NSURLProtectionSpace *space = challenge.protectionSpace;
  SecTrustRef trust = space.serverTrust;
  if (trust &&
      [space.authenticationMethod
          isEqualToString:NSURLAuthenticationMethodServerTrust] &&
      [space.host isEqualToString:self.host]) {
    NSArray *chain = CFBridgingRelease(SecTrustCopyCertificateChain(trust));
    if (chain.count) {
      NSData *der = CFBridgingRelease(SecCertificateCopyData(
          (__bridge SecCertificateRef)chain.firstObject));
      unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(der.bytes, (CC_LONG)der.length, bytes);
      NSMutableString *hex = [NSMutableString string];
      for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        [hex appendFormat:@"%02x", bytes[i]];

      NSString *expected = _pendingPin.length ? _pendingPin : self.pinnedFingerprint;
      if (expected.length == 64) {
        if ([hex isEqualToString:expected.lowercaseString]) {
          _capturedPin = hex;
          done(NSURLSessionAuthChallengeUseCredential,
               [NSURLCredential credentialForTrust:trust]);
          return;
        }
        done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        return;
      }

      // First-time Trust-On-First-Use (TOFU) capture during explicit pairing ONLY.
      if (_tofuPending) {
        _capturedPin = hex;
        done(NSURLSessionAuthChallengeUseCredential,
             [NSURLCredential credentialForTrust:trust]);
        return;
      }

      // Standard CA-trusted certificate fallback (e.g. Let's Encrypt / custom CA).
      if (SecTrustEvaluateWithError(trust, nil)) {
        done(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        return;
      }
    }
  }
  done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
}

- (void)request:(NSString *)object
         method:(NSString *)method
           args:(NSDictionary *)args
   allowRelogin:(BOOL)allowRelogin
          reply:(Reply)reply {
  BOOL login = [object isEqualToString:@"session"];
  NSString *sid = login ? @"00000000000000000000000000000000" : _sid;
  if (!sid) {
    reply(nil, L(@"请先配对网关"));
    return;
  }
  NSURL *url = [NSURL
      URLWithString:[NSString stringWithFormat:@"https://%@/ubus", self.host]];
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"POST";
  [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
  req.HTTPBody = [NSJSONSerialization dataWithJSONObject:@{
    @"jsonrpc" : @"2.0",
    @"id" : @1,
    @"method" : @"call",
    @"params" : @[ sid, object, method, args ]
  }
                                                 options:0
                                                   error:nil];
  [[_session
      dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
          if (err || !data) {
            reply(
                nil,
                L(@"无法连接。请检查局域网权限、管理 Wi-Fi 和 R4S 的证书指纹。"));
            return;
          }
          NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data
                                                               options:0
                                                                 error:nil];
          NSArray *r =
              [json isKindOfClass:NSDictionary.class] ? json[@"result"] : nil;
          if (![r isKindOfClass:NSArray.class] || r.count < 2 ||
              [r[0] intValue] != 0 ||
              ![r[1] isKindOfClass:NSDictionary.class]) {
            BOOL expired = [json isKindOfClass:NSDictionary.class] &&
                           [json[@"error"][@"code"] intValue] == -32002;
            if (expired) {
              self->_sid = nil;
              if (!login && allowRelogin) {
                [self login:readKey()
                      reply:^(NSDictionary *d, NSString *lerr) {
                        if (lerr) {
                          reply(nil, lerr);
                          return;
                        }
                        [self request:object
                               method:method
                                 args:args
                         allowRelogin:NO
                                reply:reply];
                      }];
                return;
              }
            }
            reply(nil, login ? L(@"配对码无效或移动账号未启用")
                             : L(@"会话已失效或权限不足，请重新刷新"));
            return;
          }
          NSDictionary *d = r[1];
          if (d[@"error"]) {
            reply(nil, d[@"message"] ? NMBackend(d[@"message"]) : L(@"请求未完成"));
            return;
          }
          reply(d, nil);
        }] resume];
}

- (void)login:(NSString *)token reply:(Reply)reply {
  if (!token.length) {
    reply(nil, L(@"请在设置中配对"));
    return;
  }
  [self request:@"session"
         method:@"login"
           args:@{
             @"username" : @"netmind-mobile",
             @"password" : token,
             @"timeout" : @3600
           }
   allowRelogin:NO
          reply:^(NSDictionary *d, NSString *err) {
            self->_sid = [d[@"ubus_rpc_session"] copy];
            reply(d, self->_sid ? nil : (err ?: L(@"未获取会话")));
          }];
}

- (void)pair:(NSString *)tokenOrURI address:(NSString *)host reply:(Reply)reply {
  NSString *raw = [tokenOrURI
      stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
  NSString *targetHost = [host
      stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
  NSString *token = raw;
  NSString *explicitPin = nil;

  // Support one-line pairing URI: netmind://<host>/<token>/<cert_sha256>
  if ([raw hasPrefix:@"netmind://"]) {
    NSString *rest = [raw substringFromIndex:10];
    NSArray *parts = [rest componentsSeparatedByString:@"/"];
    if (parts.count >= 2) {
      targetHost = parts[0];
      token = parts[1];
      if (parts.count >= 3 && isValidHex64(parts[2]))
        explicitPin = [parts[2] lowercaseString];
    }
  }

  if (!isValidLocalHost(targetHost)) {
    reply(nil, L(@"请输入有效的局域网路由器地址（如 192.168.1.1）"));
    return;
  }
  if (token.length < 8) {
    reply(nil, L(@"配对码无效或移动账号未启用"));
    return;
  }

  NSString *oldHost = self.host;
  self.host = targetHost;
  _pendingPin = explicitPin;
  _capturedPin = nil;
  _tofuPending = (explicitPin.length == 0);

  [self login:token
        reply:^(NSDictionary *d, NSString *err) {
          self->_tofuPending = NO;
          self->_pendingPin = nil;
          if (err) {
            self.host = oldHost;
            self->_capturedPin = nil;
            reply(nil, err);
            return;
          }
          NSMutableDictionary *q = query();
          NSDictionary *v = @{
            (__bridge id)
            kSecValueData : [token dataUsingEncoding:NSUTF8StringEncoding],
            (__bridge id)kSecAttrAccessible :
                (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly
          };
          OSStatus rc = SecItemUpdate((__bridge CFDictionaryRef)q,
                                      (__bridge CFDictionaryRef)v);
          if (rc == errSecItemNotFound) {
            [q addEntriesFromDictionary:v];
            rc = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
          }
          if (rc) {
            self->_sid = nil;
            reply(nil, L(@"钥匙串不可用，请核对签名"));
            return;
          }
          NSUserDefaults *ud = NSUserDefaults.standardUserDefaults;
          [ud setObject:targetHost forKey:kNMHostKey];
          if (explicitPin.length == 64)
            [ud setObject:explicitPin forKey:kNMPinnedFPKey];
          else if (self->_capturedPin.length == 64)
            [ud setObject:self->_capturedPin forKey:kNMPinnedFPKey];
          [ud synchronize];
          reply(@{}, nil);
        }];
}

- (void)call:(NSString *)method args:(NSDictionary *)args reply:(Reply)reply {
  if (_sid) {
    [self request:@"luci.netmind" method:method args:args allowRelogin:YES reply:reply];
    return;
  }
  [self login:readKey()
        reply:^(NSDictionary *d, NSString *err) {
          if (err) {
            reply(nil, err);
            return;
          }
          [self request:@"luci.netmind" method:method args:args allowRelogin:NO reply:reply];
        }];
}
@end
