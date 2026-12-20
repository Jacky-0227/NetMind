#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, NMLangMode) {
  NMLangModeAuto = 0,
  NMLangModeZH = 1,
  NMLangModeEN = 2,
};

NS_ASSUME_NONNULL_BEGIN

NMLangMode NMGetLangMode(void);
void NMSetLangMode(NMLangMode mode);
BOOL NMIsEnglish(void);

/// Translates a static Chinese UI string or format string to English when English is active.
NSString *NML(NSString *zh);

/// Translates dynamic strings returned from the R4S backend (device states, risk levels,
/// vendor names, threat intel status, timestamps, rule status, etc.) when English is active.
NSString *NMBackend(NSString *_Nullable raw);

#define L(s) NML(s)
#define LF(fmt, ...) [NSString stringWithFormat:NML(fmt), __VA_ARGS__]

NS_ASSUME_NONNULL_END
