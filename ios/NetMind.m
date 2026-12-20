#import "Gateway.h"
#import "Lang.h"
#import <objc/message.h>

#define F(fmt, ...) [NSString stringWithFormat:NML(fmt), __VA_ARGS__]

static UIColor *tint(void) {
  return [UIColor colorWithDynamicProvider:^UIColor *(UITraitCollection *t) {
    return t.userInterfaceStyle == UIUserInterfaceStyleDark
               ? [UIColor colorWithRed:.18 green:.90 blue:.76 alpha:1]
               : [UIColor colorWithRed:.00 green:.45 blue:.40 alpha:1];
  }];
}
static NSArray *arr(id v) { return [v isKindOfClass:NSArray.class] ? v : @[]; }
static NSDictionary *dict(id v) {
  return [v isKindOfClass:NSDictionary.class] ? v : @{};
}
static double num(id v) {
  return [v respondsToSelector:@selector(doubleValue)] ? [v doubleValue] : 0;
}
static NSString *sizeText(id v) {
  return [v isKindOfClass:NSNumber.class]
             ? [NSByteCountFormatter
                   stringFromByteCount:[v longLongValue]
                            countStyle:NSByteCountFormatterCountStyleBinary]
             : @"—";
}
static NSString *memGBText(double gb) {
  return gb < 1.0 ? F(@"%.0f MB", gb * 1024.0) : F(@"%.2f GB", gb);
}
static NSString *rate(id v) {
  if (![v isKindOfClass:NSNumber.class])
    return @"—";
  double r = num(v);
  if (r >= 1000.0)
    return F(@"%.2f Mbps", r / 1000.0);
  if (r >= 8.0)
    return F(@"%.0f KB/s", r / 8.0);
  return F(@"%.1f kbps", r);
}
static NSString *durationText(double sec) {
  long long s = (long long)sec;
  if (s < 60)
    return F(@"%lld 秒", s);
  long long d = s / 86400, h = (s % 86400) / 3600, m = (s % 3600) / 60;
  if (d > 0)
    return F(@"%lld 天 %lld 小时", d, h);
  if (h > 0)
    return F(@"%lld 小时 %lld 分", h, m);
  return F(@"%lld 分钟", m);
}
static NSString *clockText(id t) {
  static NSDateFormatter *f;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    f = [NSDateFormatter new];
    f.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:28800];
    f.dateFormat = @"MM/dd HH:mm";
  });
  return num(t)
             ? [f stringFromDate:[NSDate dateWithTimeIntervalSince1970:num(t)]]
             : @"—";
}
static NSString *shortGroup(NSString *g) {
  return g ?: @"";
}
static UIColor *nodeColor(NSString *node) {
  if ([node isEqual:@"DIRECT"])
    return UIColor.systemBlueColor;
  if ([node isEqual:@"REJECT"])
    return UIColor.systemRedColor;
  return tint();
}
static NSString *nodeDisplayName(NSString *node) {
  if ([node isEqual:@"DIRECT"])
    return L(@"直连");
  if ([node isEqual:@"REJECT"])
    return L(@"拦截");
  return node.length ? node : L(@"未知节点");
}
static UILabel *label(NSString *s, UIFontTextStyle style, UIColor *color) {
  UILabel *l = [UILabel new];
  l.font = [UIFont preferredFontForTextStyle:style];
  l.adjustsFontForContentSizeCategory = YES;
  l.text = NML(s);
  l.numberOfLines = 0;
  l.textColor = color ?: UIColor.labelColor;
  return l;
}
static UILabel *bodyParagraph(NSString *s) {
  UILabel *l = label(@"", UIFontTextStyleBody, UIColor.labelColor);
  NSMutableParagraphStyle *ps = [NSMutableParagraphStyle new];
  ps.lineSpacing = 4.5;
  l.attributedText = [[NSAttributedString alloc]
      initWithString:s ?: @""
          attributes:@{
            NSFontAttributeName :
                [UIFont preferredFontForTextStyle:UIFontTextStyleBody],
            NSForegroundColorAttributeName : UIColor.labelColor,
            NSParagraphStyleAttributeName : ps
          }];
  return l;
}
static UILabel *note(NSString *s) {
  return label(s, UIFontTextStyleSubheadline, UIColor.secondaryLabelColor);
}
static UIView *pill(NSString *text, UIColor *color) {
  UILabel *l = [UILabel new];
  l.text = NML(text);
  l.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
  l.textColor = color;
  l.translatesAutoresizingMaskIntoConstraints = NO;
  [l setContentHuggingPriority:UILayoutPriorityRequired
                       forAxis:UILayoutConstraintAxisHorizontal];
  [l setContentCompressionResistancePriority:UILayoutPriorityRequired
                                     forAxis:UILayoutConstraintAxisHorizontal];
  UIView *wrap = [UIView new];
  wrap.backgroundColor = [color colorWithAlphaComponent:.16];
  wrap.layer.cornerRadius = 10;
  wrap.layer.cornerCurve = kCACornerCurveContinuous;
  [wrap addSubview:l];
  [NSLayoutConstraint activateConstraints:@[
    [l.topAnchor constraintEqualToAnchor:wrap.topAnchor constant:3],
    [l.bottomAnchor constraintEqualToAnchor:wrap.bottomAnchor constant:-3],
    [l.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:8],
    [l.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor constant:-8]
  ]];
  return wrap;
}
static UIStackView *stack(NSArray *views) {
  UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:views];
  v.axis = UILayoutConstraintAxisVertical;
  v.spacing = 8;
  return v;
}
static UIStackView *hstack(NSArray *views, CGFloat spacing) {
  UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:views];
  v.axis = UILayoutConstraintAxisHorizontal;
  v.spacing = spacing;
  v.alignment = UIStackViewAlignmentCenter;
  return v;
}
static UIStackView *panel(NSArray *v) {
  UIStackView *c = stack(v);
  c.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
  c.layer.cornerRadius = 20;
  c.layer.cornerCurve = kCACornerCurveContinuous;
  c.layoutMarginsRelativeArrangement = YES;
  c.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(16, 16, 16, 16);
  return c;
}
static UIView *divider(void) {
  UIView *d = [UIView new];
  d.backgroundColor = UIColor.separatorColor;
  [d.heightAnchor constraintEqualToConstant:0.5].active = YES;
  return d;
}
static UIButton *makeButton(NSString *title, NSString *icon, BOOL filled,
                            BOOL compact, UIColor *color,
                            void (^action)(void)) {
  UIButtonConfiguration *c =
      filled ? UIButtonConfiguration.filledButtonConfiguration
             : UIButtonConfiguration.tintedButtonConfiguration;
  c.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
  if (icon.length) {
    c.image = [UIImage systemImageNamed:icon];
    c.imagePadding = 6;
  }
  c.title = NML(title);
  c.baseBackgroundColor = color ?: tint();
  if (!filled && color)
    c.baseForegroundColor = color;
  if (compact)
    c.contentInsets = NSDirectionalEdgeInsetsMake(7, 13, 7, 13);
  UIButton *b = [UIButton
      buttonWithConfiguration:c
                primaryAction:[UIAction
                                  actionWithHandler:^(__kindof UIAction *a) {
                                    if (action)
                                      action();
                                  }]];
  [b.heightAnchor constraintGreaterThanOrEqualToConstant:compact ? 36 : 44]
      .active = YES;
  return b;
}
static UIButton *button(NSString *title, NSString *icon, BOOL filled,
                        void (^action)(void)) {
  return makeButton(title, icon, filled, NO, nil, action);
}
static UIVisualEffectView *makeGlassView(CGFloat radius) {
  UIVisualEffect *effect = nil;
  if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26) {
    Class cls = NSClassFromString(@"UIGlassEffect");
    SEL make = NSSelectorFromString(@"effectWithStyle:");
    if ([cls respondsToSelector:make])
      effect = ((id (*)(id, SEL, NSInteger))objc_msgSend)(cls, make, 0);
  }
  UIVisualEffectView *v = [[UIVisualEffectView alloc]
      initWithEffect:
          effect
              ?: [UIBlurEffect
                     effectWithStyle:UIBlurEffectStyleSystemChromeMaterial]];
  v.layer.cornerCurve = kCACornerCurveContinuous;
  v.layer.cornerRadius = radius;
  v.clipsToBounds = YES;
  return v;
}
static UIView *glass(UIView *control) {
  UIVisualEffectView *v = makeGlassView(22);
  [v.contentView addSubview:control];
  control.translatesAutoresizingMaskIntoConstraints = NO;
  [NSLayoutConstraint activateConstraints:@[
    [control.leadingAnchor constraintEqualToAnchor:v.contentView.leadingAnchor
                                          constant:6],
    [control.trailingAnchor constraintEqualToAnchor:v.contentView.trailingAnchor
                                           constant:-6],
    [control.topAnchor constraintEqualToAnchor:v.contentView.topAnchor
                                      constant:6],
    [control.bottomAnchor constraintEqualToAnchor:v.contentView.bottomAnchor
                                         constant:-6],
    [control.heightAnchor constraintGreaterThanOrEqualToConstant:32]
  ]];
  return v;
}

@interface TapCard : UIControl
@property(nonatomic, copy) void (^onTap)(void);
@end
@implementation TapCard
+ (instancetype)cardWithViews:(NSArray *)views onTap:(void (^)(void))onTap {
  TapCard *card = [TapCard new];
  card.onTap = onTap;
  card.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
  card.layer.cornerRadius = 20;
  card.layer.cornerCurve = kCACornerCurveContinuous;
  UIStackView *inner = stack(views);
  inner.userInteractionEnabled = NO;
  inner.translatesAutoresizingMaskIntoConstraints = NO;
  [card addSubview:inner];
  [NSLayoutConstraint activateConstraints:@[
    [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
    [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
    [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
    [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor
                                         constant:-14]
  ]];
  [card addTarget:card
                action:@selector(fired)
      forControlEvents:UIControlEventTouchUpInside];
  return card;
}
- (void)setHighlighted:(BOOL)highlighted {
  [super setHighlighted:highlighted];
  self.alpha = highlighted ? 0.72 : 1.0;
}
- (void)fired {
  if (_onTap)
    _onTap();
}
@end

@interface Graph : UIView
@property(nonatomic, copy) NSArray *points;
@end
@implementation Graph
- (void)drawRect:(CGRect)rect {
  CGFloat width = CGRectGetWidth(self.bounds),
          topPad = 18,
          height = CGRectGetHeight(self.bounds) - topPad - 6;
  if (height <= 10)
    return;
  NSArray *keys = @[ @"down_kbps", @"up_kbps" ];
  double peak = 1;
  for (NSDictionary *p in _points)
    for (NSString *k in keys)
      peak = MAX(peak, num(p[k]));
  for (int i = 0; i < 4; i++) {
    UIBezierPath *l = [UIBezierPath bezierPath];
    CGFloat y = topPad + i * height / 3.0;
    [l moveToPoint:CGPointMake(0, y)];
    [l addLineToPoint:CGPointMake(width, y)];
    [[UIColor.whiteColor colorWithAlphaComponent:.13] setStroke];
    [l stroke];
  }
  NSString *scaleStr = F(@"峰值 %@", rate(@(peak)));
  [scaleStr drawAtPoint:CGPointMake(2, 1)
         withAttributes:@{
           NSFontAttributeName : [UIFont systemFontOfSize:11
                                                   weight:UIFontWeightMedium],
           NSForegroundColorAttributeName :
               [UIColor.whiteColor colorWithAlphaComponent:.72]
         }];
  for (int j = 0; j < 2; j++) {
    UIBezierPath *path = [UIBezierPath bezierPath];
    BOOL on = NO;
    for (NSUInteger i = 0; i < _points.count; i++) {
      NSDictionary *p = _points[i];
      id v = p[keys[j]];
      if (![v isKindOfClass:NSNumber.class] ||
          (p[@"valid"] && ![p[@"valid"] boolValue])) {
        on = NO;
        continue;
      }
      CGPoint pt = CGPointMake(i * width / MAX((NSInteger)_points.count - 1, 1),
                               topPad + height - height * num(v) / peak);
      if (on)
        [path addLineToPoint:pt];
      else
        [path moveToPoint:pt];
      on = YES;
    }
    if (j) {
      CGFloat dash[] = {5, 3};
      [path setLineDash:dash count:2 phase:0];
    }
    path.lineJoinStyle = kCGLineJoinRound;
    path.lineWidth = 2.2;
    [(j ? [UIColor colorWithRed:1 green:.74 blue:.41 alpha:1]
        : [UIColor colorWithRed:.31 green:1 blue:.84 alpha:1]) setStroke];
    [path stroke];
  }
}
@end

@interface GradientCard : UIView
@property(nonatomic, strong) UIColor *startColor, *endColor, *borderTint;
@end
@implementation GradientCard
+ (Class)layerClass {
  return CAGradientLayer.class;
}
+ (instancetype)cardFrom:(UIColor *)c1
                      to:(UIColor *)c2
                  border:(UIColor *)b
                   views:(NSArray *)views {
  GradientCard *card = [GradientCard new];
  card.startColor = c1;
  card.endColor = c2;
  card.borderTint = b;
  card.layer.cornerRadius = 24;
  card.layer.cornerCurve = kCACornerCurveContinuous;
  card.layer.borderWidth = 1.0;
  card.clipsToBounds = YES;
  CAGradientLayer *gl = (CAGradientLayer *)card.layer;
  gl.startPoint = CGPointMake(0, 0);
  gl.endPoint = CGPointMake(1, 1);
  gl.colors = @[ (__bridge id)c1.CGColor, (__bridge id)c2.CGColor ];
  card.layer.borderColor = [b colorWithAlphaComponent:.38].CGColor;
  UIStackView *inner = stack(views);
  inner.spacing = 12;
  inner.translatesAutoresizingMaskIntoConstraints = NO;
  [card addSubview:inner];
  [NSLayoutConstraint activateConstraints:@[
    [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
    [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
    [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
    [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor
                                         constant:-18]
  ]];
  return card;
}
@end

static UIBezierPath *shieldPathInRect(CGRect r) {
  CGFloat x0 = CGRectGetMinX(r), x1 = CGRectGetMaxX(r), cx = CGRectGetMidX(r);
  CGFloat y0 = CGRectGetMinY(r), y1 = CGRectGetMaxY(r);
  CGFloat w = CGRectGetWidth(r), h = CGRectGetHeight(r);
  UIBezierPath *p = [UIBezierPath bezierPath];
  [p moveToPoint:CGPointMake(cx, y0)];
  [p addLineToPoint:CGPointMake(x1, y0 + h * 0.165)];
  [p addLineToPoint:CGPointMake(x1 - w * 0.015, y0 + h * 0.455)];
  [p addCurveToPoint:CGPointMake(cx, y1)
       controlPoint1:CGPointMake(x1 - w * 0.035, y0 + h * 0.76)
       controlPoint2:CGPointMake(cx + w * 0.24, y0 + h * 0.915)];
  [p addCurveToPoint:CGPointMake(x0 + w * 0.015, y0 + h * 0.455)
       controlPoint1:CGPointMake(cx - w * 0.24, y0 + h * 0.915)
       controlPoint2:CGPointMake(x0 + w * 0.035, y0 + h * 0.76)];
  [p addLineToPoint:CGPointMake(x0, y0 + h * 0.165)];
  [p closePath];
  p.lineJoinStyle = kCGLineJoinRound;
  p.lineCapStyle = kCGLineCapRound;
  return p;
}

@interface ProtectionShieldView : UIView
@property(nonatomic) NSInteger alertLevel; // 0=protected, 1=review, 2=high-risk
@property(nonatomic, strong) UIColor *accent;
@end
@implementation ProtectionShieldView
- (void)drawRect:(CGRect)rect {
  CGContextRef ctx = UIGraphicsGetCurrentContext();
  UIColor *col = _accent ?: tint();
  CGRect outerRect = CGRectInset(self.bounds, 10.0, 9.0);
  CGRect innerRect = CGRectInset(outerRect, 7.5, 8.0);

  UIBezierPath *outer = shieldPathInRect(outerRect);
  UIBezierPath *inner = shieldPathInRect(innerRect);

  // Layer 1: Soft ambient outer glow + dark glass body
  CGContextSaveGState(ctx);
  CGContextSetShadowWithColor(ctx, CGSizeZero, 14, [col colorWithAlphaComponent:.52].CGColor);
  [[col colorWithAlphaComponent:.14] setFill];
  [outer fill];
  CGContextRestoreGState(ctx);

  // Layer 2: Luminous translucent inner layered shield
  CGContextSaveGState(ctx);
  [inner addClip];
  CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
  NSArray *gCols = @[
    (__bridge id)[col colorWithAlphaComponent:.46].CGColor,
    (__bridge id)[col colorWithAlphaComponent:.16].CGColor
  ];
  CGFloat locs[] = {0.0, 1.0};
  CGGradientRef grad = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)gCols, locs);
  CGContextDrawLinearGradient(
      ctx, grad,
      CGPointMake(CGRectGetMidX(innerRect), CGRectGetMinY(innerRect)),
      CGPointMake(CGRectGetMidX(innerRect), CGRectGetMaxY(innerRect)), 0);
  CGGradientRelease(grad);
  CGColorSpaceRelease(cs);
  CGContextRestoreGState(ctx);

  // Layer 3: Crisp luminous white outer shield border
  CGContextSaveGState(ctx);
  CGContextSetShadowWithColor(ctx, CGSizeZero, 7, [col colorWithAlphaComponent:.45].CGColor);
  outer.lineWidth = 4.2;
  [UIColor.whiteColor setStroke];
  [outer stroke];
  CGContextRestoreGState(ctx);

  // Layer 4: Center bold white checkmark (or alert exclamation when high-risk)
  CGFloat cx = CGRectGetMidX(outerRect), cy = CGRectGetMidY(outerRect);
  CGFloat w = CGRectGetWidth(outerRect), h = CGRectGetHeight(outerRect);
  CGContextSaveGState(ctx);
  CGContextSetShadowWithColor(ctx, CGSizeMake(0, 1), 4,
                              [UIColor.blackColor colorWithAlphaComponent:.22].CGColor);
  if (_alertLevel >= 2) {
    UIBezierPath *stem = [UIBezierPath bezierPath];
    [stem moveToPoint:CGPointMake(cx, cy - h * 0.16)];
    [stem addLineToPoint:CGPointMake(cx, cy + h * 0.05)];
    stem.lineWidth = 5.4;
    stem.lineCapStyle = kCGLineCapRound;
    [UIColor.whiteColor setStroke];
    [stem stroke];

    UIBezierPath *dot = [UIBezierPath
        bezierPathWithOvalInRect:CGRectMake(cx - 3.2, cy + h * 0.125, 6.4, 6.4)];
    [UIColor.whiteColor setFill];
    [dot fill];
  } else {
    UIBezierPath *chk = [UIBezierPath bezierPath];
    [chk moveToPoint:CGPointMake(cx - w * 0.18, cy + h * 0.005)];
    [chk addLineToPoint:CGPointMake(cx - w * 0.035, cy + h * 0.145)];
    [chk addLineToPoint:CGPointMake(cx + w * 0.215, cy - h * 0.125)];
    chk.lineWidth = 5.4;
    chk.lineCapStyle = kCGLineCapRound;
    chk.lineJoinStyle = kCGLineJoinRound;
    [UIColor.whiteColor setStroke];
    [chk stroke];
  }
  CGContextRestoreGState(ctx);
}
@end

@interface RiskBarChartView : UIView
@property(nonatomic, copy) NSArray *items;
@end
@implementation RiskBarChartView
- (void)drawRect:(CGRect)rect {
  if (!_items.count)
    return;
  CGFloat w = CGRectGetWidth(self.bounds), h = CGRectGetHeight(self.bounds);
  CGFloat topPad = 18, botPad = 22, chartH = h - topPad - botPad;
  if (chartH <= 12)
    return;

  NSInteger maxVal = 1;
  for (NSDictionary *it in _items)
    maxVal = MAX(maxVal, (NSInteger)num(it[@"alerts"]) + (NSInteger)num(it[@"new_devices"]));

  // Subtle horizontal guide lines
  for (int i = 0; i < 3; i++) {
    CGFloat y = topPad + i * chartH / 2.0;
    UIBezierPath *g = [UIBezierPath bezierPath];
    [g moveToPoint:CGPointMake(0, y)];
    [g addLineToPoint:CGPointMake(w, y)];
    [[UIColor.labelColor colorWithAlphaComponent:.08] setStroke];
    [g stroke];
  }

  CGFloat colW = w / (CGFloat)_items.count;
  CGFloat barW = MIN(22.0, colW * 0.52);
  UIColor *alertCol = [UIColor colorWithRed:1.0 green:.46 blue:.28 alpha:1];
  UIColor *devCol = [UIColor colorWithRed:.25 green:.78 blue:.74 alpha:.85];

  for (NSUInteger i = 0; i < _items.count; i++) {
    NSDictionary *it = _items[i];
    NSInteger al = (NSInteger)num(it[@"alerts"]);
    NSInteger nd = (NSInteger)num(it[@"new_devices"]);
    NSInteger tot = al + nd;
    CGFloat cx = colW * i + colW / 2.0;
    CGFloat x = cx - barW / 2.0;

    // Track pill behind bar
    UIBezierPath *bg = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(x, topPad, barW, chartH)
                                                  cornerRadius:6];
    [[UIColor.labelColor colorWithAlphaComponent:.06] setFill];
    [bg fill];

    CGFloat curY = topPad + chartH;
    if (nd > 0) {
      CGFloat dh = MAX(6.0, chartH * (CGFloat)nd / (CGFloat)maxVal);
      curY -= dh;
      UIBezierPath *p = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(x, curY, barW, dh)
                                                   cornerRadius:al > 0 ? 3 : 6];
      [devCol setFill];
      [p fill];
    }
    if (al > 0) {
      CGFloat ah = MAX(6.0, chartH * (CGFloat)al / (CGFloat)maxVal);
      if (nd > 0) curY -= 2;
      curY -= ah;
      if (curY < topPad) {
        ah -= (topPad - curY);
        curY = topPad;
      }
      UIBezierPath *p = [UIBezierPath bezierPathWithRoundedRect:CGRectMake(x, curY, barW, MAX(4, ah))
                                                   cornerRadius:6];
      [alertCol setFill];
      [p fill];
    }
    if (tot > 0) {
      NSString *tStr = F(@"%ld", (long)tot);
      NSDictionary *ta = @{
        NSFontAttributeName : [UIFont monospacedDigitSystemFontOfSize:10 weight:UIFontWeightSemibold],
        NSForegroundColorAttributeName : al > 0 ? alertCol : UIColor.secondaryLabelColor
      };
      CGSize ts = [tStr sizeWithAttributes:ta];
      [tStr drawAtPoint:CGPointMake(cx - ts.width / 2, MAX(1, curY - ts.height - 2)) withAttributes:ta];
    }

    NSString *dt = it[@"date"] ?: @"";
    NSDictionary *da = @{
      NSFontAttributeName : [UIFont systemFontOfSize:10 weight:UIFontWeightRegular],
      NSForegroundColorAttributeName : UIColor.secondaryLabelColor
    };
    CGSize ds = [dt sizeWithAttributes:da];
    [dt drawAtPoint:CGPointMake(cx - ds.width / 2, topPad + chartH + 5) withAttributes:da];
  }
}
@end

static UIColor *riskColor(NSString *lv) {
  if ([lv isEqual:@"高"])
    return UIColor.systemRedColor;
  if ([lv isEqual:@"中高"] || [lv isEqual:@"中"])
    return UIColor.systemOrangeColor;
  return UIColor.systemGreenColor;
}

static NSArray *eventCopy(NSDictionary *e) {
  NSString *rule = e[@"rule_id"];
  if ([rule isEqual:@"D01"])
    return @[ @"新设备接入", @"可以使用家里的网络和带宽。", @"wifi" ];
  if ([rule isEqual:@"D02"]) {
    NSString *title = e[@"title"];
    if ([title containsString:@"深夜"])
      return @[ @"深夜持续上传", @"设备在深夜大量外传数据，建议核对。", @"moon.stars" ];
    return @[ @"上传量明显增加", @"视频通话和游戏可能会卡顿。", @"arrow.up.circle" ];
  }
  if ([rule isEqual:@"D03"])
    return @[
      @"短时间大量建立连接", @"可能是应用更新，也可能存在异常连接。",
      @"globe"
    ];
  if ([rule isEqual:@"D04"])
    return @[
      @"连接了新地址", @"应用加载内容时也会出现，暂不能判断有害。",
      @"network.badge.shield.half.filled"
    ];
  if ([rule isEqual:@"D05"])
    return @[
      @"反复访问同一地址", @"可能是后台同步，尚无证据表明设备被控制。",
      @"clock.arrow.2.circlepath"
    ];
  if ([rule isEqual:@"S01"]) {
    NSString *name = e[@"title"];
    if ([name containsString:@"阻止"] || [name containsString:@"拦截"])
      return @[ @"已拦截风险地址", @"这次访问没有成功。", @"shield.lefthalf.filled" ];
    if ([name containsString:@"尝试"])
      return @[ @"尝试连接风险地址", @"尚未确认是否连上。", @"exclamationmark.shield" ];
    return @[ @"连上了风险地址", @"这台设备可能有安全风险。", @"exclamationmark.shield" ];
  }
  if ([rule isEqual:@"S02"] || [rule isEqual:@"D02+S02"])
    return @[
      @"多维异常关联", @"上传异常同时伴随新连接线索，建议优先检查该设备。",
      @"exclamationmark.shield.fill"
    ];
  if ([rule isEqual:@"P01"])
    return @[ @"上传接近满速", @"其他设备上网或打游戏可能变慢。", @"arrow.up.circle" ];
  if ([rule isEqual:@"P02"]) {
    BOOL overseas = [e[@"subject_alias"] containsString:@"境外"] ||
                    [e[@"title"] containsString:@"境外"];
    BOOL timeout = [e[@"title"] containsString:@"超时"];
    NSString *head = overseas ? (timeout ? @"境外线路连续超时" : @"境外线路响应变慢")
                              : (timeout ? @"国内线路连续超时" : @"国内线路响应变慢");
    NSString *sub = NMIsEnglish() ? nil : e[@"summary_local"];
    if (!sub.length || sub.length > 72)
      sub = overseas ? @"代理出口或境外节点偏慢，访问外网可能卡顿。"
                     : @"国内参考线路偏慢，打开国内网页或服务可能卡顿。";
    return @[ head, sub, overseas ? @"globe.asia.australia" : @"globe" ];
  }
  if ([rule isEqual:@"H01"])
    return @[ @"网络记录中断", @"这段时间的用量统计可能不完整。", @"clock.badge.exclamationmark" ];
  if ([rule isEqual:@"H02"])
    return @[ @"存储写保护", @"新记录暂时无法写入 SD 卡。", @"externaldrive.badge.exclamationmark" ];
  if ([rule isEqual:@"H03"])
    return @[ @"路由器负载较高", @"家里网络响应可能变慢。", @"gauge.with.needle" ];
  if ([rule isEqual:@"Q01"])
    return @[ @"出口队列拥堵", @"语音通话或联机游戏可能卡顿。", @"waveform.path.ecg" ];
  return @[ e[@"title"] ?: @"网络变化", @"可点按查看详情。", @"bell" ];
}
static NSString *eventDevice(NSDictionary *e) {
  if ([e[@"device_label"] length])
    return NMBackend(e[@"device_label"]);
  NSString *rule = e[@"rule_id"];
  if ([rule hasPrefix:@"D"] || [rule hasPrefix:@"S"])
    return L(@"未识别设备");
  if ([rule isEqual:@"P02"])
    return [e[@"subject_alias"] containsString:@"境外"]
               ? L(@"境外线路（Google 204）")
               : L(@"国内线路（小米 204）");
  return L(@"家中路由器");
}

@interface NMEventCell : UITableViewCell
@property(nonatomic, strong) UILabel *headline, *timeLabel, *device, *impact,
    *statusBadge;
@property(nonatomic, strong) UIView *statusWrap;
@property(nonatomic, strong) UIImageView *symbol;
@property(nonatomic, strong) UIStackView *topLine;
@end
@implementation NMEventCell
- (instancetype)initWithStyle:(UITableViewCellStyle)style
              reuseIdentifier:(NSString *)identifier {
  if ((self = [super initWithStyle:style reuseIdentifier:identifier])) {
    self.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    _headline = label(@"", UIFontTextStyleHeadline, nil);
    _timeLabel = label(@"", UIFontTextStyleCaption1, UIColor.secondaryLabelColor);
    _device = label(@"", UIFontTextStyleSubheadline, nil);
    _impact = label(@"", UIFontTextStyleFootnote, UIColor.secondaryLabelColor);
    _symbol = [UIImageView new];
    _symbol.contentMode = UIViewContentModeScaleAspectFit;
    [_timeLabel
        setContentCompressionResistancePriority:UILayoutPriorityRequired
                                        forAxis:UILayoutConstraintAxisHorizontal];
    _statusBadge = [UILabel new];
    _statusBadge.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption2];
    _statusBadge.translatesAutoresizingMaskIntoConstraints = NO;
    _statusWrap = [UIView new];
    _statusWrap.layer.cornerRadius = 8;
    _statusWrap.layer.cornerCurve = kCACornerCurveContinuous;
    [_statusWrap addSubview:_statusBadge];
    [NSLayoutConstraint activateConstraints:@[
      [_statusBadge.topAnchor constraintEqualToAnchor:_statusWrap.topAnchor
                                             constant:2],
      [_statusBadge.bottomAnchor
          constraintEqualToAnchor:_statusWrap.bottomAnchor
                         constant:-2],
      [_statusBadge.leadingAnchor
          constraintEqualToAnchor:_statusWrap.leadingAnchor
                         constant:7],
      [_statusBadge.trailingAnchor
          constraintEqualToAnchor:_statusWrap.trailingAnchor
                         constant:-7]
    ]];
    [_statusWrap
        setContentHuggingPriority:UILayoutPriorityRequired
                          forAxis:UILayoutConstraintAxisHorizontal];
    [_statusWrap
        setContentCompressionResistancePriority:UILayoutPriorityRequired
                                        forAxis:UILayoutConstraintAxisHorizontal];

    _topLine = hstack(@[ _headline, _timeLabel ], 8);
    UIStackView *metaLine = hstack(@[ _device, _statusWrap ], 8);
    UIStackView *lines = stack(@[ _topLine, metaLine, _impact ]);
    lines.spacing = 4;
    UIStackView *row = hstack(@[ _symbol, lines ], 12);
    row.alignment = UIStackViewAlignmentTop;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [self.contentView addSubview:row];
    UILayoutGuide *g = self.contentView.layoutMarginsGuide;
    [NSLayoutConstraint activateConstraints:@[
      [_symbol.widthAnchor constraintEqualToConstant:24],
      [_symbol.heightAnchor constraintEqualToConstant:24],
      [row.topAnchor constraintEqualToAnchor:g.topAnchor constant:4],
      [row.bottomAnchor constraintEqualToAnchor:g.bottomAnchor constant:-4],
      [row.leadingAnchor constraintEqualToAnchor:g.leadingAnchor],
      [row.trailingAnchor constraintEqualToAnchor:g.trailingAnchor]
    ]];
    self.isAccessibilityElement = YES;
  }
  return self;
}
- (void)layoutSubviews {
  BOOL large = UIContentSizeCategoryIsAccessibilityCategory(
      self.traitCollection.preferredContentSizeCategory);
  _topLine.axis = large ? UILayoutConstraintAxisVertical
                        : UILayoutConstraintAxisHorizontal;
  _topLine.alignment = large ? UIStackViewAlignmentLeading
                             : UIStackViewAlignmentFirstBaseline;
  [super layoutSubviews];
}
- (void)displayEvent:(NSDictionary *)e {
  NSArray *copy = eventCopy(e);
  NSString *state = e[@"user_label"];
  if ([state isEqual:@"排查中"])
    state = @"待核实";
  _headline.text = L(copy[0]);
  _timeLabel.text = clockText(e[@"start_utc_s"]);
  _device.text = eventDevice(e);
  _impact.text = L(copy[1]);
  _symbol.image = [UIImage systemImageNamed:copy[2]];
  NSString *rule = e[@"rule_id"];
  if ([rule isEqual:@"S02"] || [rule isEqual:@"D02+S02"])
    _symbol.tintColor = UIColor.systemRedColor;
  else if ([rule hasPrefix:@"S"] || [rule isEqual:@"D02"] ||
           [rule isEqual:@"D03"] || [rule isEqual:@"D04"] ||
           [rule isEqual:@"D05"] || [rule isEqual:@"H02"] ||
           [rule isEqual:@"P02"])
    _symbol.tintColor = UIColor.systemOrangeColor;
  else
    _symbol.tintColor = tint();

  if (state.length) {
    _statusWrap.hidden = NO;
    _statusBadge.text = L(state);
    UIColor *c =
        [state isEqual:@"正常"] ? UIColor.systemGreenColor : UIColor.systemOrangeColor;
    _statusBadge.textColor = c;
    _statusWrap.backgroundColor = [c colorWithAlphaComponent:.15];
  } else {
    _statusWrap.hidden = YES;
  }
  self.accessibilityLabel =
      F(@"%@，%@，%@，%@", _headline.text, _timeLabel.text, _device.text,
        _impact.text);
}
@end

@interface Monitor : UIViewController <UITableViewDelegate, UITableViewDataSource>
// page: 0=总览 1=设备 2=事件 3=问答 4=安全中心 5=历史 6=设备详情 7=报告 8=设置 9=事件调查
@property NSInteger page, choice, windowIndex, eventFilter;
@property(nonatomic, strong) UIStackView *body;
@property(nonatomic, strong) UIScrollView *scroll;
@property(nonatomic, strong) NSTimer *timer;
@property(nonatomic, strong) NSDictionary *model, *answer, *lastArgs, *detailDevice,
    *detailTotal, *detailBaseline, *detailProfile, *detailIncident,
    *detailInvestigation;
@property(nonatomic, copy) NSString *lastMethod, *detailRoutine, *pendingQuestion,
    *reviewIncidentID, *reviewUserLabel, *previousJob;
@property(nonatomic) long long detailStamp;
@property BOOL busy, detailFresh, isRootTab;
@property(nonatomic, strong) UITableView *eventTable;
@property(nonatomic, strong) NSArray *eventRows, *filteredEvents;
@property(nonatomic, strong) NSMutableArray *chatHistory;
@property(nonatomic, strong) UITextField *chatInput;
@property(nonatomic, strong) UIButton *chatSend, *chatQuick;
@property NSUInteger serial;
@end

@implementation Monitor
- (void)viewDidLoad {
  [super viewDidLoad];
  self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
  if (!_chatHistory)
    _chatHistory = [NSMutableArray array];

  _scroll = [UIScrollView new];
  _scroll.translatesAutoresizingMaskIntoConstraints = NO;
  _scroll.alwaysBounceVertical = YES;
  [self.view addSubview:_scroll];
  _body = stack(@[]);
  _body.spacing = 12;
  _body.translatesAutoresizingMaskIntoConstraints = NO;
  [_scroll addSubview:_body];

  UILayoutGuide *g = _scroll.contentLayoutGuide;
  [NSLayoutConstraint activateConstraints:@[
    [_scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
    [_scroll.leadingAnchor
        constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
    [_scroll.trailingAnchor
        constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
    [_body.topAnchor constraintEqualToAnchor:g.topAnchor constant:8],
    [_body.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:16],
    [_body.trailingAnchor constraintEqualToAnchor:g.trailingAnchor
                                         constant:-16],
    [_body.bottomAnchor constraintEqualToAnchor:g.bottomAnchor constant:-20],
    [_body.widthAnchor
        constraintEqualToAnchor:_scroll.frameLayoutGuide.widthAnchor
                       constant:-32]
  ]];

  if (_isRootTab) {
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"gearshape"]
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(openSettings)];
    self.navigationItem.leftBarButtonItem.accessibilityLabel = @"设置";
  }

  if (_page == 3) {
    // Sleek floating Liquid-Glass pill composer — zero boxy borders, zero clash with tab bar
    _scroll.keyboardDismissMode = UIScrollViewKeyboardDismissModeInteractive;
    UITapGestureRecognizer *dismissTap = [[UITapGestureRecognizer alloc]
        initWithTarget:self
                action:@selector(dismissKeyboard)];
    dismissTap.cancelsTouchesInView = NO;
    [_scroll addGestureRecognizer:dismissTap];

    UIView *dock = [UIView new];
    dock.translatesAutoresizingMaskIntoConstraints = NO;
    dock.backgroundColor = UIColor.clearColor;
    [self.view addSubview:dock];

    UIVisualEffectView *pillBox = makeGlassView(25);
    pillBox.translatesAutoresizingMaskIntoConstraints = NO;
    pillBox.layer.borderWidth = 0.5;
    pillBox.layer.borderColor =
        [UIColor.labelColor colorWithAlphaComponent:.14].CGColor;
    [dock addSubview:pillBox];

    __weak Monitor *w = self;
    UIButton *quickBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *qc = UIButtonConfiguration.plainButtonConfiguration;
    qc.image = [UIImage
        systemImageNamed:@"command"
       withConfiguration:[UIImageSymbolConfiguration
                             configurationWithPointSize:17
                                                 weight:UIImageSymbolWeightMedium]];
    qc.baseForegroundColor = tint();
    qc.contentInsets = NSDirectionalEdgeInsetsZero;
    quickBtn.configuration = qc;
    quickBtn.accessibilityLabel = L(@"快捷问题");
    quickBtn.showsMenuAsPrimaryAction = YES;
    quickBtn.menu = [self quickPromptMenu];
    _chatQuick = quickBtn;
    [quickBtn.widthAnchor constraintEqualToConstant:34].active = YES;
    [quickBtn.heightAnchor constraintEqualToConstant:34].active = YES;

    _chatInput = [UITextField new];
    _chatInput.placeholder = L(@"问点什么，例如“目前内存占用”");
    _chatInput.accessibilityLabel = L(@"输入问题");
    _chatInput.borderStyle = UITextBorderStyleNone;
    _chatInput.backgroundColor = UIColor.clearColor;
    _chatInput.returnKeyType = UIReturnKeySend;
    _chatInput.clearButtonMode = UITextFieldViewModeWhileEditing;
    _chatInput.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    _chatInput.adjustsFontForContentSizeCategory = YES;
    [_chatInput.heightAnchor constraintGreaterThanOrEqualToConstant:36].active =
        YES;
    [_chatInput addAction:[UIAction actionWithHandler:^(__kindof UIAction *a) {
                  [w sendFromComposer];
                }]
         forControlEvents:UIControlEventEditingDidEndOnExit];

    UIButtonConfiguration *sc = UIButtonConfiguration.filledButtonConfiguration;
    sc.cornerStyle = UIButtonConfigurationCornerStyleCapsule;
    sc.baseBackgroundColor = tint();
    sc.baseForegroundColor = UIColor.blackColor;
    sc.image = [UIImage
        systemImageNamed:@"arrow.up"
       withConfiguration:[UIImageSymbolConfiguration
                             configurationWithPointSize:15
                                                 weight:UIImageSymbolWeightBold]];
    sc.contentInsets = NSDirectionalEdgeInsetsZero;
    _chatSend = [UIButton
        buttonWithConfiguration:sc
                  primaryAction:[UIAction
                                    actionWithHandler:^(__kindof UIAction *a) {
                                      [w sendFromComposer];
                                    }]];
    _chatSend.accessibilityLabel = L(@"发送问题");
    [_chatSend.widthAnchor constraintEqualToConstant:34].active = YES;
    [_chatSend.heightAnchor constraintEqualToConstant:34].active = YES;

    UIStackView *compose = hstack(@[ quickBtn, _chatInput, _chatSend ], 6);
    compose.translatesAutoresizingMaskIntoConstraints = NO;
    [pillBox.contentView addSubview:compose];

    [NSLayoutConstraint activateConstraints:@[
      [_scroll.bottomAnchor constraintEqualToAnchor:dock.topAnchor],
      [dock.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
      [dock.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
      [dock.bottomAnchor
          constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor],
      [pillBox.topAnchor constraintEqualToAnchor:dock.topAnchor constant:6],
      [pillBox.bottomAnchor constraintEqualToAnchor:dock.bottomAnchor
                                           constant:-10],
      [pillBox.leadingAnchor
          constraintEqualToAnchor:dock.safeAreaLayoutGuide.leadingAnchor
                         constant:14],
      [pillBox.trailingAnchor
          constraintEqualToAnchor:dock.safeAreaLayoutGuide.trailingAnchor
                         constant:-14],
      [compose.topAnchor constraintEqualToAnchor:pillBox.contentView.topAnchor
                                        constant:6],
      [compose.bottomAnchor
          constraintEqualToAnchor:pillBox.contentView.bottomAnchor
                         constant:-6],
      [compose.leadingAnchor
          constraintEqualToAnchor:pillBox.contentView.leadingAnchor
                         constant:8],
      [compose.trailingAnchor
          constraintEqualToAnchor:pillBox.contentView.trailingAnchor
                         constant:-8]
    ]];
    return;
  }

  [_scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor].active =
      YES;

  if (_page == 2) {
    _eventTable = [[UITableView alloc] initWithFrame:CGRectZero
                                               style:UITableViewStyleInsetGrouped];
    _eventTable.translatesAutoresizingMaskIntoConstraints = NO;
    _eventTable.rowHeight = UITableViewAutomaticDimension;
    _eventTable.estimatedRowHeight = 104;
    _eventTable.delegate = self;
    _eventTable.dataSource = self;
    _eventTable.hidden = YES;
    [_eventTable registerClass:NMEventCell.class forCellReuseIdentifier:@"event"];
    [self.view addSubview:_eventTable];
    [NSLayoutConstraint activateConstraints:@[
      [_eventTable.topAnchor constraintEqualToAnchor:self.view.topAnchor],
      [_eventTable.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
      [_eventTable.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
      [_eventTable.trailingAnchor
          constraintEqualToAnchor:self.view.trailingAnchor]
    ]];
  }

  if (_page == 6 || _page == 9)
    return;

  UIRefreshControl *r = [UIRefreshControl new];
  [r addTarget:self
                action:@selector(refresh)
      forControlEvents:UIControlEventValueChanged];
  if (_eventTable)
    _eventTable.refreshControl = r;
  else
    _scroll.refreshControl = r;
  self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
      initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]
              style:UIBarButtonItemStylePlain
             target:self
             action:@selector(refresh)];
  self.navigationItem.rightBarButtonItem.accessibilityLabel = @"刷新";
}
- (void)dismissKeyboard {
  [self.view endEditing:YES];
}
- (void)sendFromComposer {
  NSString *text = _chatInput.text;
  _chatInput.text = @"";
  [self submitQuestion:text];
}
- (UIMenu *)quickPromptMenu {
  __weak Monitor *w = self;
  NSArray *items = @[
    @[ @"今天整体正常吗？", @"今天整体正常吗？" ],
    @[ @"目前内存占用多少？", @"目前内存占用多少？" ],
    @[ @"为什么打游戏延迟高或卡顿？", @"为什么现在延迟高或网速慢？" ],
    @[ @"有没有可疑流量？", @"有没有可疑流量？" ],
    @[ @"谁在上传？", @"谁在上传？" ],
    @[ @"现在有几台设备在线？", @"现在有几台设备在线？" ],
    @[ @"路由器温度和 CPU 负载", @"路由器温度多少？" ],
    @[ @"磁盘还有多少空间？", @"磁盘还有多少空间？" ],
    @[ @"今天用了多少流量？", @"今天用了多少流量？" ],
    @[ @"近七天周报", @"近七天周报" ],
    @[ @"有没有新设备？", @"有没有新设备？" ],
    @[ @"各网段流量对比", @"各网段流量对比如何？" ]
  ];
  NSMutableArray *actions = [NSMutableArray array];
  for (NSArray *pair in items) {
    [actions addObject:[UIAction actionWithTitle:L(pair[0])
                                           image:nil
                                      identifier:nil
                                         handler:^(__kindof UIAction *a) {
                                           w.pendingQuestion = L(pair[0]);
                                           [w submitQuestion:pair[1]];
                                         }]];
  }
  return [UIMenu menuWithTitle:L(@"快捷提问") children:actions];
}
- (void)viewWillAppear:(BOOL)animated {
  [super viewWillAppear:animated];
  if (_page == 6) {
    [self renderDeviceDetail];
    return;
  }
  if (_page == 9) {
    [self renderInvestigation];
    return;
  }
  [self refresh];
  if (_page < 2) {
    __weak Monitor *w = self;
    _timer = [NSTimer
        scheduledTimerWithTimeInterval:_page == 0 ? 10 : 30
                               repeats:YES
                                 block:^(NSTimer *t) {
                                   if (UIApplication.sharedApplication
                                               .applicationState ==
                                           UIApplicationStateActive &&
                                       !w.presentedViewController &&
                                       !w.scroll.dragging &&
                                       !w.scroll.decelerating && !w.busy &&
                                       Gateway.shared.paired &&
                                       !UIAccessibilityIsVoiceOverRunning())
                                     [w refresh];
                                 }];
  }
}
- (void)viewDidDisappear:(BOOL)animated {
  [super viewDidDisappear:animated];
  [_timer invalidate];
  _timer = nil;
}
- (void)clear {
  if (_eventTable) {
    _eventTable.hidden = YES;
    _scroll.hidden = NO;
    _eventRows = nil;
  }
  for (UIView *v in self.body.arrangedSubviews)
    [v removeFromSuperview];
}
- (void)add:(UIView *)v {
  [self.body addArrangedSubview:v];
}
- (void)message:(NSString *)text {
  UIAlertController *a =
      [UIAlertController alertControllerWithTitle:@"NetMind"
                                          message:L(text)
                                   preferredStyle:UIAlertControllerStyleAlert];
  [a addAction:[UIAlertAction actionWithTitle:L(@"好")
                                        style:UIAlertActionStyleDefault
                                      handler:nil]];
  [self presentViewController:a animated:YES completion:nil];
}
- (void)confirm:(NSString *)title
        message:(NSString *)msg
         action:(NSString *)actTitle
    destructive:(BOOL)destructive
           then:(void (^)(void))block {
  UIAlertController *a =
      [UIAlertController alertControllerWithTitle:L(title)
                                          message:L(msg)
                                   preferredStyle:UIAlertControllerStyleAlert];
  [a addAction:[UIAlertAction actionWithTitle:L(@"取消")
                                        style:UIAlertActionStyleCancel
                                      handler:nil]];
  [a addAction:[UIAlertAction
                   actionWithTitle:L(actTitle)
                             style:destructive ? UIAlertActionStyleDestructive
                                               : UIAlertActionStyleDefault
                           handler:^(UIAlertAction *act) {
                             if (block)
                               block();
                           }]];
  [self presentViewController:a animated:YES completion:nil];
}
- (void)prompt:(NSString *)title
          hint:(NSString *)hint
        secure:(BOOL)secure
          then:(void (^)(NSString *))block {
  UIAlertController *a =
      [UIAlertController alertControllerWithTitle:L(title)
                                          message:L(hint)
                                   preferredStyle:UIAlertControllerStyleAlert];
  [a addTextFieldWithConfigurationHandler:^(UITextField *t) {
    t.secureTextEntry = secure;
    t.autocorrectionType = UITextAutocorrectionTypeNo;
    t.autocapitalizationType = UITextAutocapitalizationTypeNone;
    t.clearButtonMode = UITextFieldViewModeWhileEditing;
  }];
  [a addAction:[UIAlertAction actionWithTitle:L(@"取消")
                                        style:UIAlertActionStyleCancel
                                      handler:nil]];
  __weak UIAlertController *weak = a;
  [a addAction:[UIAlertAction
                   actionWithTitle:L(@"确定")
                             style:UIAlertActionStyleDefault
                           handler:^(UIAlertAction *act) {
                             block(
                                 [weak.textFields.firstObject.text
                                     stringByTrimmingCharactersInSet:
                                         NSCharacterSet
                                             .whitespaceAndNewlineCharacterSet]
                                     ?: @"");
                           }]];
  [self presentViewController:a animated:YES completion:nil];
}
- (UIView *)selector:(NSArray *)items
               index:(NSInteger)index
              change:(void (^)(NSInteger))change {
  NSMutableArray *locItems = [NSMutableArray arrayWithCapacity:items.count];
  for (NSString *it in items)
    [locItems addObject:L(it)];
  UISegmentedControl *s = [[UISegmentedControl alloc] initWithItems:locItems];
  s.selectedSegmentIndex = index;
  [s addAction:[UIAction actionWithHandler:^(__kindof UIAction *a) {
       change([(UISegmentedControl *)a.sender selectedSegmentIndex]);
     }]
      forControlEvents:UIControlEventValueChanged];
  return glass(s);
}
- (void)pair {
  __weak Monitor *w = self;
  [self prompt:@"连接路由器"
          hint:@"粘贴 pair-mobile.sh 输出的 netmind:// 配对串，或直接输入配对码。"
        secure:YES
          then:^(NSString *token) {
            [Gateway.shared pair:token
                         address:Gateway.shared.host
                           reply:^(NSDictionary *d, NSString *e) {
                             if (e)
                               [w message:e];
                             else {
                               w.tabBarController.selectedIndex = 0;
                               [w refresh];
                             }
                           }];
          }];
}
- (void)welcome {
  __weak Monitor *w = self;
  [self clear];
  [self add:panel(@[
          label(@"NetMind", UIFontTextStyleLargeTitle, tint()),
          note(@"家庭网络监控与 AI 诊断助手"),
          note(F(@"当前网关地址：%@", Gateway.shared.host)),
          makeButton(@"设置路由器地址", @"network", NO, YES, nil, ^{
            [w prompt:@"路由器地址"
                  hint:@"输入 OpenWrt 局域网 IP 或域名（如 192.168.1.1）"
                secure:NO
                  then:^(NSString *h) {
                    if (h.length) {
                      Gateway.shared.host = h;
                      [w welcome];
                    }
                  }];
          }),
          button(@"配对网关", @"link", YES, ^{
            [w pair];
          })
        ])];
}
- (void)openSettings {
  Monitor *m = [Monitor new];
  m.page = 8;
  m.title = L(@"设置");
  m.hidesBottomBarWhenPushed = YES;
  [self.navigationController pushViewController:m animated:YES];
}
- (void)applyLanguage {
  NSArray *names = @[ @"总览", @"设备", @"事件", @"问答", @"安全" ],
          *titles = @[ @"总览", @"设备", @"事件", @"问答", @"安全中心" ];
  UITabBarController *tbc = self.tabBarController;
  NSArray *vcs = tbc.viewControllers;
  for (NSUInteger i = 0; i < MIN(vcs.count, (NSUInteger)5); i++) {
    UINavigationController *n = vcs[i];
    n.tabBarItem.title = L(names[i]);
    Monitor *root = (Monitor *)n.viewControllers.firstObject;
    root.title = L(titles[i]);
    if (root.chatInput)
      root.chatInput.placeholder = L(@"问点什么，例如“目前内存占用”");
    if (root.chatQuick)
      root.chatQuick.menu = [root quickPromptMenu];
    if (root.isViewLoaded)
      [root refresh];
  }
  self.title = L(@"设置");
  [self refresh];
}
- (void)jumpToTab:(NSInteger)idx {
  self.tabBarController.selectedIndex = idx;
}
- (void)openChatWithQuestion:(NSString *)q {
  self.tabBarController.selectedIndex = 3;
  UINavigationController *nav = self.tabBarController.viewControllers[3];
  [nav popToRootViewControllerAnimated:NO];
  Monitor *chat = (Monitor *)nav.viewControllers.firstObject;
  [chat submitQuestion:q];
}
- (void)refresh {
  if (!Gateway.shared.paired) {
    [_scroll.refreshControl endRefreshing];
    [_eventTable.refreshControl endRefreshing];
    [self welcome];
    return;
  }
  if (_page == 3) {
    [_scroll.refreshControl endRefreshing];
    [self questions];
    return;
  }
  if (_page == 6) {
    [self renderDeviceDetail];
    return;
  }
  if (_page == 9) {
    [self renderInvestigation];
    return;
  }
  NSUInteger serial = ++_serial;
  _busy = YES;
  NSString *meth = @[
    @"overview", @"devices", @"incidents", @"status", @"incidents", @"history",
    @"devices", @"report", @"status"
  ][_page];
  NSDictionary *args = @{};
  if (_page == 1)
    args = @{@"hours" : @[ @1, @24, @168 ][_windowIndex]};
  if (_page == 7)
    args = @{@"period" : @[ @"day", @"week", @"month" ][_windowIndex]};
  if (_page == 5)
    args = @{
      @"granularity" : _windowIndex ? @"hour" : @"minute",
      @"recent" : @1,
      @"source" : @"r4s-live",
      @"hours" : _windowIndex ? @720 : @24,
      @"ifname" :
          @[ @"eth0", @"eth1.50", @"eth1.20", @"eth1.60", @"br-lan" ][_choice]
    };
  if (!_body.arrangedSubviews.count && !_eventRows)
    [self add:note(@"正在读取网关…")];
  [Gateway.shared
       call:meth
       args:args
      reply:^(NSDictionary *d, NSString *e) {
        if (serial != self.serial)
          return;
        [self.scroll.refreshControl endRefreshing];
        [self.eventTable.refreshControl endRefreshing];
        self.busy = NO;
        [self clear];
        self.model = d;
        if (e) {
          [self add:panel(@[
                  label(@"未连接", UIFontTextStyleHeadline, nil), note(e)
                ])];
          if (self.page == 8)
            [self welcome];
          return;
        }
        switch (self.page) {
        case 0:
          [self live];
          break;
        case 1:
          [self devices];
          break;
        case 2:
          [self events];
          break;
        case 4:
          [self securityCenter];
          break;
        case 5:
          [self history];
          break;
        case 7:
          [self reportView];
          break;
        case 8:
          [self settings];
          break;
        }
      }];
}
- (UIView *)chart:(NSArray *)a
          caption:(NSString *)caption
         subtitle:(NSString *)sub {
  Graph *g = [Graph new];
  g.points = a;
  g.backgroundColor = UIColor.clearColor;
  g.opaque = NO;
  [g.heightAnchor constraintEqualToConstant:142].active = YES;
  g.isAccessibilityElement = YES;
  g.accessibilityLabel = @"下行和上行趋势";
  g.accessibilityValue = caption;
  NSMutableArray *rows = [NSMutableArray
      arrayWithObject:label(caption, UIFontTextStyleTitle2, UIColor.whiteColor)];
  if (sub.length)
    [rows addObject:label(sub, UIFontTextStyleCaption1,
                          [UIColor.whiteColor colorWithAlphaComponent:.78])];
  [rows addObject:g];
  [rows addObject:label(@"━━  下行     ┄┄  上行", UIFontTextStyleFootnote,
                        [UIColor.whiteColor colorWithAlphaComponent:.85])];
  UIStackView *v = panel(rows);
  v.backgroundColor = [UIColor colorWithRed:.035 green:.17 blue:.22 alpha:1];
  return v;
}

// MARK: - OpenClash Proxy Nodes Section (shown inside Overview -> 代理 tab!)
- (void)appendOpenClashSection {
  NSDictionary *oc = dict(_model[@"openclash"]);
  BOOL avail = [oc[@"available"] boolValue];
  NSArray *ocDevs = arr(oc[@"devices"]);
  NSArray *groups = arr(oc[@"groups"]);

  // Card 1: Per-Device Active OpenClash Nodes
  NSMutableArray *devRows = [NSMutableArray array];
  [devRows addObject:hstack(@[
             label(@"OpenClash 设备节点", UIFontTextStyleHeadline, nil),
             pill(avail ? @"已联动" : @"等待连接",
                  avail ? UIColor.systemGreenColor : UIColor.systemOrangeColor)
           ], 8)];

  if (!ocDevs.count) {
    [devRows addObject:note(avail ? @"当前暂无代理网段设备记录" : @"OpenClash 状态未就绪")];
  } else {
    for (NSUInteger i = 0; i < ocDevs.count; i++) {
      NSDictionary *d = ocDevs[i];
      if (i > 0)
        [devRows addObject:divider()];
      NSInteger links = (NSInteger)num(d[@"links"]);
      NSString *title = d[@"name"] ?: d[@"ip"];
      [devRows addObject:hstack(@[
                 label(title, UIFontTextStyleSubheadline, UIColor.labelColor),
                 note(d[@"ip"] ?: @""),
                 [UIView new],
                 label(links > 0 ? F(@"%ld 连接", (long)links) : @"空闲",
                       UIFontTextStyleCaption1,
                       links > 0 ? tint() : UIColor.secondaryLabelColor)
               ], 6)];

      NSArray *nodes = arr(d[@"nodes"]);
      if (nodes.count) {
        for (NSDictionary *n in nodes) {
          NSString *nName = n[@"node"] ?: @"";
          NSInteger nLinks = (NSInteger)num(n[@"links"]);
          NSMutableArray *gShort = [NSMutableArray array];
          for (NSString *g in arr(n[@"groups"]))
            [gShort addObject:shortGroup(g)];
          NSString *gText =
              gShort.count ? [gShort componentsJoinedByString:@" · "] : @"";
          NSMutableArray *line = [NSMutableArray
              arrayWithObject:pill(nodeDisplayName(nName), nodeColor(nName))];
          if (gText.length)
            [line addObject:label(gText, UIFontTextStyleCaption1,
                                  UIColor.secondaryLabelColor)];
          [line addObject:[UIView new]];
          [line addObject:label(F(@"× %ld", (long)nLinks),
                                UIFontTextStyleCaption1,
                                UIColor.secondaryLabelColor)];
          [devRows addObject:hstack(line, 8)];
        }
      } else {
        [devRows addObject:label(@"暂无活跃代理连接", UIFontTextStyleCaption1,
                                 UIColor.secondaryLabelColor)];
      }
    }
  }
  [self add:panel(devRows)];

  // Card 2: OpenClash Strategy Groups -> Selected Nodes
  if (groups.count) {
    NSMutableArray *gRows = [NSMutableArray
        arrayWithObject:label(@"当前策略组出口", UIFontTextStyleHeadline, nil)];
    for (NSDictionary *g in groups) {
      NSString *gName = shortGroup(g[@"group"]);
      NSString *nowNode = g[@"now"] ?: @"";
      NSInteger delay = (NSInteger)num(g[@"delay"]);
      NSMutableArray *line = [NSMutableArray
          arrayWithObjects:label(gName, UIFontTextStyleSubheadline,
                                 UIColor.secondaryLabelColor),
                           [UIView new],
                           pill(nodeDisplayName(nowNode), nodeColor(nowNode)),
                           nil];
      if (delay > 0)
        [line addObject:label(F(@"%ld ms", (long)delay),
                              UIFontTextStyleCaption1,
                              UIColor.secondaryLabelColor)];
      [gRows addObject:hstack(line, 8)];
    }
    [self add:panel(gRows)];
  }
}

// MARK: - Tab 1: 总览 (Dashboard)
- (void)live {
  __weak Monitor *w = self;
  NSDictionary *rep = dict(_model[@"report"]);
  NSDictionary *sum = dict(_model[@"summary"]);
  if (!arr(rep[@"interfaces"]).count) {
    [self add:note(@"等待首个采集周期…")];
    return;
  }
  NSDictionary *h = dict(rep[@"health"]);

  // Row 1: Network Health + Family Security side-by-side cards
  BOOL hWarn = [sum[@"health_level"] isEqual:@"warn"];
  UIColor *hColor = hWarn ? UIColor.systemOrangeColor : UIColor.systemGreenColor;
  NSString *hTitle = sum[@"health_text"] ?: @"运行正常";
  double cpuShow = [h[@"current_cpu_pct"] isKindOfClass:NSNumber.class]
                       ? num(h[@"current_cpu_pct"])
                       : num(h[@"cpu_mean_pct"]);
  double tempShow = [h[@"current_temp_c"] isKindOfClass:NSNumber.class]
                        ? num(h[@"current_temp_c"])
                        : num(h[@"max_temp_c"]);
  TapCard *healthCard = [TapCard
      cardWithViews:@[
        hstack(@[ pill(@"网络健康", hColor), [UIView new] ], 4),
        label(hTitle, UIFontTextStyleHeadline, nil),
        note(F(@"CPU %.1f%% · %.1f °C", cpuShow, tempShow))
      ]
              onTap:^{
                [w openChatWithQuestion:@"今天整体正常吗？"];
              }];

  NSInteger unrev = (NSInteger)num(sum[@"unreviewed_alerts"]);
  UIColor *sColor =
      unrev > 0 ? UIColor.systemOrangeColor : UIColor.systemGreenColor;
  TapCard *secCard = [TapCard
      cardWithViews:@[
        hstack(@[ pill(@"家庭安全", sColor), [UIView new] ], 4),
        label(unrev > 0 ? F(@"%ld 条待核实", (long)unrev) : @"一切正常",
              UIFontTextStyleHeadline, nil),
        note(unrev > 0 ? @"点按进入安全中心" : @"点按进入安全中心")
      ]
              onTap:^{
                [w jumpToTab:4];
              }];
  UIStackView *topGrid = hstack(@[ healthCard, secCard ], 10);
  topGrid.distribution = UIStackViewDistributionFillEqually;
  topGrid.alignment = UIStackViewAlignmentFill;
  [self add:topGrid];

  // Interface selector + live chart
  NSDictionary *cur = nil;
  NSString *name =
      @[ @"eth0", @"eth1.50", @"eth1.20", @"eth1.60", @"br-lan" ][_choice];
  for (NSDictionary *item in arr(rep[@"interfaces"]))
    if ([item[@"meta"][@"ifname"] isEqual:name])
      cur = item;
  NSArray *a = arr(cur[@"series"]);
  NSDictionary *p = a.lastObject;

  [self add:[self selector:@[ @"出口", @"代理", @"直连", @"游戏", @"管理" ]
                     index:_choice
                    change:^(NSInteger i) {
                      w.choice = i;
                      [w clear];
                      [w live];
                    }]];

  NSMutableArray *subParts = [NSMutableArray array];
  if (_choice == 0 && [sum[@"upload_util_pct"] isKindOfClass:NSNumber.class])
    [subParts addObject:F(@"上行占宽带 %.1f%%", num(sum[@"upload_util_pct"]))];
  if ([rep[@"end_hk"] length])
    [subParts addObject:F(@"更新于 %@", rep[@"end_hk"])];
  if ([cur[@"coverage_pct"] isKindOfClass:NSNumber.class] &&
      num(cur[@"coverage_pct"]) < 95.0)
    [subParts addObject:F(@"覆盖 %.0f%%", num(cur[@"coverage_pct"]))];

  [self add:[self chart:a
                caption:F(@"↓ %@    ↑ %@", rate(p[@"down_kbps"]),
                          rate(p[@"up_kbps"]))
               subtitle:[subParts componentsJoinedByString:@"  ·  "]]];

  // When viewing 「代理」 tab, immediately show live OpenClash per-device nodes & strategy groups!
  if (_choice == 1) {
    [self appendOpenClashSection];
  } else {
    // Row 2: Online Devices + Route Latency side-by-side cards
    NSInteger onlineCount = (NSInteger)num(sum[@"online_devices"]);
    NSString *topDev = sum[@"top_device_name"];
    TapCard *devCard = [TapCard
        cardWithViews:@[
          note(@"在线设备"),
          label(F(@"%ld 台", (long)onlineCount), UIFontTextStyleTitle2, tint()),
          note(topDev.length ? F(@"活跃：%@", topDev) : @"点按查看全部设备")
        ]
                onTap:^{
                  [w jumpToTab:1];
                }];

    NSInteger cnMs = [sum[@"cn_probe_ms"] isKindOfClass:NSNumber.class]
                         ? [sum[@"cn_probe_ms"] integerValue]
                         : -1;
    NSInteger glMs = [sum[@"global_probe_ms"] isKindOfClass:NSNumber.class]
                         ? [sum[@"global_probe_ms"] integerValue]
                         : -1;
    NSString *routeHeadline =
        (cnMs >= 0 || glMs >= 0)
            ? F(@"%@ / %@", cnMs >= 0 ? F(@"%ldms", (long)cnMs) : @"—",
                glMs >= 0 ? F(@"%ldms", (long)glMs) : @"—")
            : @"等待测速";
    TapCard *routeCard = [TapCard
        cardWithViews:@[
          note(@"出口线路（国内 / 境外）"),
          label(routeHeadline, UIFontTextStyleTitle3, nil),
          note([sum[@"core_ok"] boolValue] ? @"分流核心正常" : @"点按查看线路")
        ]
                onTap:^{
                  [w jumpToTab:1];
                }];
    UIStackView *midGrid = hstack(@[ devCard, routeCard ], 10);
    midGrid.distribution = UIStackViewDistributionFillEqually;
    midGrid.alignment = UIStackViewAlignmentFill;
    [self add:midGrid];
  }

  // Recent 1h usage & quick actions
  UIStackView *hourBtns = hstack(@[
    makeButton(@"历史趋势", @"chart.xyaxis.line", NO, YES, nil, ^{
      Monitor *m = [Monitor new];
      m.page = 5;
      m.choice = w.choice;
      m.title = L(@"历史");
      m.hidesBottomBarWhenPushed = YES;
      [w.navigationController pushViewController:m animated:YES];
    }),
    makeButton(@"周期报告", @"doc.text.magnifyingglass", NO, YES, nil, ^{
      Monitor *m = [Monitor new];
      m.page = 7;
      m.title = L(@"网络报告");
      m.hidesBottomBarWhenPushed = YES;
      [w.navigationController pushViewController:m animated:YES];
    })
  ], 10);
  hourBtns.distribution = UIStackViewDistributionFillEqually;
  [self add:panel(@[
          label(@"近一小时累计", UIFontTextStyleHeadline, nil),
          label(F(@"↓ %@    ↑ %@", sizeText(cur[@"down_bytes"]),
                  sizeText(cur[@"up_bytes"])),
                UIFontTextStyleTitle3, tint()),
          note(F(@"%@ – %@  ·  上行峰值 %@", rep[@"start_hk"] ?: @"—",
                 rep[@"end_hk"] ?: @"—", rate(cur[@"up_peak_kbps"]))),
          hourBtns
        ])];

  // Router status card with intuitive current memory used/total (%) & clean queue state
  NSString *memLine;
  if ([h[@"mem_total_gib"] isKindOfClass:NSNumber.class] &&
      num(h[@"mem_total_gib"]) > 0 &&
      [h[@"current_mem_used_gib"] isKindOfClass:NSNumber.class]) {
    memLine = F(@"内存已用 %@ / %@（%.1f%%）",
                memGBText(num(h[@"current_mem_used_gib"])),
                memGBText(num(h[@"mem_total_gib"])),
                num(h[@"current_mem_used_pct"]));
  } else {
    memLine = F(@"可用内存 %.2f GB", num(h[@"min_mem_avail_gib"]));
  }
  long long totalDrops = 0, maxBacklog = 0;
  for (NSDictionary *q in arr(rep[@"queues"][@"interfaces"])) {
    totalDrops += (long long)num(q[@"drops_delta"]);
    maxBacklog = MAX(maxBacklog, (long long)num(q[@"max_backlog_pkts"]));
  }
  NSString *queueStr =
      (totalDrops == 0 && maxBacklog == 0)
          ? @"出口队列畅通（无丢包积压）"
          : F(@"队列丢包 +%lld · 最大积压 %lld 包", totalDrops, maxBacklog);
  UIColor *qColor =
      (totalDrops > 0 || maxBacklog > 10) ? UIColor.systemOrangeColor : UIColor.secondaryLabelColor;

  [self add:panel(@[
          label(@"路由器状态", UIFontTextStyleHeadline, nil),
          note(F(@"%@  ·  CPU %.1f%%  ·  %.1f °C", memLine, cpuShow, tempShow)),
          label(queueStr, UIFontTextStyleSubheadline, qColor)
        ])];
}

// MARK: - Tab 6: 历史 (History)
- (void)history {
  __weak Monitor *w = self;
  [self add:[self selector:@[ @"24 小时", @"30 天" ]
                     index:_windowIndex
                    change:^(NSInteger i) {
                      w.windowIndex = i;
                      [w refresh];
                    }]];
  NSArray *rows = arr(_model[@"rows"]);
  if (!rows.count) {
    [self add:note(@"暂无已落盘的历史记录")];
    return;
  }
  NSDictionary *first = rows.firstObject, *last = rows.lastObject;
  NSString *k = _windowIndex ? @"hour_utc_s" : @"minute_utc_s";
  [self add:[self chart:rows
                caption:F(@"%@ – %@", clockText(first[k]), clockText(last[k]))
               subtitle:_windowIndex ? @"按小时汇总" : @"按分钟汇总"]];
  for (NSDictionary *r in [rows reverseObjectEnumerator]) {
    [self add:panel(@[
            label(clockText(r[k]), UIFontTextStyleHeadline, nil),
            note(F(@"↓ %@    ↑ %@", rate(r[@"down_kbps"]), rate(r[@"up_kbps"])))
          ])];
    if (_body.arrangedSubviews.count > 33)
      break;
  }
}

- (void)manage:(NSString *)action item:(NSString *)key value:(NSString *)value {
  [Gateway.shared
       call:@"manage"
       args:@{@"action" : action, @"id" : key ?: @"", @"value" : value ?: @""}
      reply:^(NSDictionary *r, NSString *e) {
        if (e) {
          [self message:e];
          return;
        }
        [self refresh];
        if ([@[ @"test", @"probe" ] containsObject:action]) {
          dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC),
                         dispatch_get_main_queue(), ^{
                           if (self.view.window)
                             [self refresh];
                         });
        }
      }];
}

// MARK: - Tab 2: 设备 (Devices)
- (UIMenu *)deviceMenuFor:(NSDictionary *)d
                    stamp:(long long)stamp
                    fresh:(BOOL)fresh
                  routine:(NSString *)routine {
  __weak Monitor *w = self;
  NSString *key = d[@"id"];
  NSMutableArray *items = [NSMutableArray array];
  if ([d[@"known"] boolValue] && fresh) {
    long long start =
        stamp - [@[ @1, @24, @168 ][_windowIndex] longLongValue] * 3600;
    [items addObject:[UIAction
                         actionWithTitle:L(@"AI 诊断这台设备")
                                   image:[UIImage systemImageNamed:@"cpu"]
                              identifier:nil
                                 handler:^(__kindof UIAction *a) {
                                   Monitor *m = [Monitor new];
                                   m.title = d[@"name"];
                                   m.page = 3;
                                   m.hidesBottomBarWhenPushed = YES;
                                   [w.navigationController
                                       pushViewController:m
                                                 animated:YES];
                                   [m submitQuestion:F(@"follow/%lld/%lld/%@/devices",
                                                       start, stamp, key)];
                                 }]];
    if (routine.length) {
      [items addObject:[UIAction
                           actionWithTitle:F(@"结束%@标记", L(routine))
                                     image:[UIImage systemImageNamed:@"xmark.circle"]
                                identifier:nil
                                   handler:^(__kindof UIAction *a) {
                                     [w manage:@"routine" item:key value:@""];
                                   }]];
    } else {
      NSMutableArray *acts = [NSMutableArray array];
      for (NSString *act in @[ @"备份", @"游戏更新", @"摄像头" ]) {
        [acts addObject:[UIAction actionWithTitle:L(act)
                                            image:nil
                                       identifier:nil
                                          handler:^(__kindof UIAction *a) {
                                            [w manage:@"routine"
                                                 item:key
                                                value:act];
                                          }]];
      }
      [items addObject:[UIMenu menuWithTitle:L(@"标记 1 小时正常活动")
                                       image:[UIImage systemImageNamed:@"clock"]
                                  identifier:nil
                                     options:0
                                    children:acts]];
    }
  }
  [items addObject:[UIAction
                       actionWithTitle:L(@"修改本地备注")
                                 image:[UIImage systemImageNamed:@"pencil"]
                            identifier:nil
                               handler:^(__kindof UIAction *a) {
                                 [w prompt:@"设备备注"
                                       hint:@"留空可恢复默认名称"
                                     secure:NO
                                       then:^(NSString *v) {
                                         [w manage:@"rename" item:key value:v];
                                       }];
                               }]];
  return [UIMenu menuWithTitle:d[@"name"] ?: L(@"设备操作") children:items];
}

- (void)devices {
  __weak Monitor *w = self;
  NSDictionary *s = dict(_model[@"snapshot"]);
  BOOL fresh = [_model[@"fresh"] boolValue];
  long long stamp = [s[@"stamp"] longLongValue];
  NSArray *devs = arr(s[@"devices"]);

  [self add:[self selector:@[ @"1 小时", @"24 小时", @"7 天" ]
                     index:_windowIndex
                    change:^(NSInteger i) {
                      w.windowIndex = i;
                      [w refresh];
                    }]];

  NSInteger unmatched = (NSInteger)num(s[@"unmatched"]);
  NSString *statusLine;
  if (!fresh) {
    statusLine = @"采集已过期，以下为最后一次快照";
  } else {
    statusLine = F(@"在线 %lu 台  ·  %@", (unsigned long)devs.count,
                   [s[@"core"] boolValue] ? @"分流正常" : @"分流未就绪");
    if (unmatched > 0)
      statusLine = F(@"%@  ·  未归属 %ld", statusLine, (long)unmatched);
  }
  [self add:note(statusLine)];

  NSMutableDictionary *tot = [NSMutableDictionary dictionary];
  for (NSDictionary *t in arr(_model[@"totals"]))
    if (t[@"Tag"])
      tot[t[@"Tag"]] = t;
  NSDictionary *routines = dict(_model[@"routines"]);
  NSDictionary *names = dict(_model[@"names"]);
  NSDictionary *baselines = dict(_model[@"baselines"]);
  NSDictionary *profiles = dict(_model[@"profiles"]);
  long long nowS = (long long)[[NSDate date] timeIntervalSince1970];

  for (NSDictionary *d in devs) {
    NSString *key = d[@"id"];
    NSDictionary *t = tot[key];
    [tot removeObjectForKey:key];
    NSString *routine = routines[key];
    NSDictionary *pf = dict(profiles[key]);
    NSString *riskLv = pf[@"risk_level"] ?: @"低";
    BOOL restricted = [pf[@"restricted"] boolValue] && num(pf[@"restrict_until_s"]) > nowS;

    UIButton *moreBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    moreBtn.configuration = UIButtonConfiguration.plainButtonConfiguration;
    moreBtn.configuration.image =
        [UIImage systemImageNamed:@"ellipsis.circle"];
    moreBtn.configuration.contentInsets = NSDirectionalEdgeInsetsMake(4, 6, 4, 2);
    moreBtn.menu = [self deviceMenuFor:d stamp:stamp fresh:fresh routine:routine];
    moreBtn.showsMenuAsPrimaryAction = YES;
    moreBtn.accessibilityLabel = F(@"%@ 更多操作", d[@"name"]);
    [moreBtn setContentHuggingPriority:UILayoutPriorityRequired
                               forAxis:UILayoutConstraintAxisHorizontal];

    NSMutableArray *headerViews =
        [NSMutableArray arrayWithObject:label(d[@"name"], UIFontTextStyleHeadline, nil)];
    if (restricted)
      [headerViews addObject:pill(@"已限网", UIColor.systemRedColor)];
    else if (![riskLv isEqual:@"低"])
      [headerViews addObject:pill(F(@"风险 %@", NMBackend(riskLv)), riskColor(riskLv))];
    if (routine.length)
      [headerViews addObject:pill(NMBackend(routine), tint())];
    [headerViews addObject:moreBtn];
    UIStackView *header = hstack(headerViews, 8);

    NSInteger links = (NSInteger)num(d[@"Links"]);
    NSString *meta = F(@"%@ · %@ · %@", d[@"zone"], NMBackend(d[@"state"]), d[@"ip"]);
    NSString *trafficStr = F(@"↓ %@    ↑ %@", sizeText(t[@"Down"]), sizeText(t[@"Up"]));
    NSMutableArray *footViews =
        [NSMutableArray arrayWithObject:label(trafficStr, UIFontTextStyleSubheadline, tint())];
    if (links > 0)
      [footViews addObject:note(F(@"%ld 连接", (long)links))];
    UIStackView *foot = hstack(footViews, 8);

    NSMutableArray *cardRows =
        [NSMutableArray arrayWithObjects:header, note(meta), foot, nil];

    NSArray *topSvcs = arr(pf[@"top_services"]);
    if (topSvcs.count) {
      NSMutableArray *subSvcs = [NSMutableArray array];
      for (NSUInteger idx = 0; idx < MIN(topSvcs.count, (NSUInteger)4); idx++)
        [subSvcs addObject:NMBackend(topSvcs[idx])];
      [cardRows addObject:label(F(@"常见目标：%@", [subSvcs componentsJoinedByString:@" · "]),
                                UIFontTextStyleCaption1, UIColor.secondaryLabelColor)];
    }

    // Show active OpenClash node pills directly on device card!
    NSDictionary *nodes = dict(d[@"nodes"]);
    if (nodes.count) {
      NSArray *sortedKeys = [nodes keysSortedByValueUsingComparator:^NSComparisonResult(id a, id b) {
        return [b compare:a];
      }];
      NSMutableArray *pills = [NSMutableArray array];
      for (NSUInteger idx = 0; idx < MIN(sortedKeys.count, (NSUInteger)3); idx++) {
        NSString *nk = sortedKeys[idx];
        [pills addObject:pill(F(@"%@ ×%@", nodeDisplayName(nk), nodes[nk]),
                              nodeColor(nk))];
      }
      [pills addObject:[UIView new]];
      [cardRows addObject:hstack(pills, 6)];
    }

    UIButton *detailBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    detailBtn.configuration = UIButtonConfiguration.plainButtonConfiguration;
    detailBtn.configuration.title = L(@"查看设备档案");
    detailBtn.configuration.image = [UIImage systemImageNamed:@"chevron.right"];
    detailBtn.configuration.imagePlacement = NSDirectionalRectEdgeTrailing;
    detailBtn.configuration.imagePadding = 4;
    detailBtn.configuration.contentInsets = NSDirectionalEdgeInsetsMake(2, 0, 0, 0);
    detailBtn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
    [detailBtn addAction:[UIAction actionWithHandler:^(__kindof UIAction *a) {
                 Monitor *m = [Monitor new];
                 m.page = 6;
                 m.title = d[@"name"];
                 m.detailDevice = d;
                 m.detailTotal = t;
                 m.detailBaseline = dict(baselines[key]);
                 m.detailProfile = pf;
                 m.detailRoutine = routine;
                 m.detailStamp = stamp;
                 m.detailFresh = fresh;
                 m.windowIndex = w.windowIndex;
                 m.hidesBottomBarWhenPushed = YES;
                 [w.navigationController pushViewController:m animated:YES];
               }]
        forControlEvents:UIControlEventTouchUpInside];
    [cardRows addObject:detailBtn];
    [self add:panel(cardRows)];
  }

  // Offline devices with traffic in selected window (compact panel)
  if (tot.count) {
    NSMutableArray *offRows =
        [NSMutableArray arrayWithObject:label(@"近期离线设备", UIFontTextStyleHeadline, nil)];
    for (NSString *key in tot) {
      NSDictionary *t = tot[key];
      NSString *dName =
          [names[key] length] ? names[key]
                              : F(@"设备 %@", key.length >= 5 ? [key substringToIndex:5] : key);
      [offRows addObject:note(F(@"%@  ·  ↓ %@  ↑ %@", dName, sizeText(t[@"Down"]),
                                sizeText(t[@"Up"])))];
    }
    [self add:panel(offRows)];
  }

  // Compact Route Quality summary card at bottom
  NSArray *probes = arr(_model[@"probes"]);
  NSString *cnStr = @"—", *glStr = @"—";
  for (NSDictionary *q in [probes reverseObjectEnumerator]) {
    if ([q[@"Path"] isEqual:@"国内 HTTPS"] && [cnStr isEqual:@"—"])
      cnStr = num(q[@"MS"]) < 0 ? @"失败" : F(@"%@ ms", q[@"MS"]);
    if ([q[@"Path"] isEqual:@"境外 HTTPS"] && [glStr isEqual:@"—"])
      glStr = num(q[@"MS"]) < 0 ? @"失败" : F(@"%@ ms", q[@"MS"]);
  }
  UIStackView *routeHead = hstack(@[
    label(@"出口线路质量", UIFontTextStyleHeadline, nil),
    makeButton(@"立即测速", @"bolt.horizontal.circle", NO, YES, nil, ^{
      [w manage:@"probe" item:nil value:nil];
    })
  ], 8);
  NSMutableArray *routeRows = [NSMutableArray arrayWithObjects:
      routeHead,
      label(F(@"国内 %@    ·    境外 %@", cnStr, glStr), UIFontTextStyleSubheadline, tint()),
      nil];
  int shown = 0;
  for (NSDictionary *q in [probes reverseObjectEnumerator]) {
    [routeRows addObject:label(F(@"%@   %@   %@", clockText(q[@"Stamp"]), NMBackend(q[@"Path"]),
                                 num(q[@"MS"]) < 0 ? @"失败" : F(@"%@ ms", q[@"MS"])),
                               UIFontTextStyleCaption1, UIColor.secondaryLabelColor)];
    if (++shown >= 4)
      break;
  }
  [self add:panel(routeRows)];
}

// MARK: - Page 6: Device Profile Detail (Full p2 Behavior Profile + Guard Control)
- (void)renderDeviceDetail {
  __weak Monitor *w = self;
  [self clear];
  NSDictionary *d = _detailDevice ?: @{};
  NSDictionary *t = _detailTotal ?: @{};
  NSDictionary *pf = dict(_detailProfile);
  NSString *key = d[@"id"] ?: @"";
  NSString *riskLv = pf[@"risk_level"] ?: @"低";
  long long nowS = (long long)[[NSDate date] timeIntervalSince1970];
  long long untilS = (long long)num(pf[@"restrict_until_s"]);
  BOOL restricted = [pf[@"restricted"] boolValue] && untilS > nowS;
  NSInteger remMin = restricted ? MAX(1, (NSInteger)((untilS - nowS + 59) / 60)) : 0;

  NSMutableArray *headBadges = [NSMutableArray arrayWithObjects:
      label(d[@"name"] ?: L(@"设备"), UIFontTextStyleTitle2, nil),
      pill(F(@"风险 %@", NMBackend(riskLv)), riskColor(riskLv)),
      nil];
  if (restricted)
    [headBadges addObject:pill(F(@"已限网 %ld分", (long)remMin), UIColor.systemRedColor)];
  else if (_detailRoutine.length)
    [headBadges addObject:pill(NMBackend(_detailRoutine), tint())];

  NSMutableArray *info = [NSMutableArray arrayWithObjects:
      hstack(headBadges, 8),
      note(F(@"网段：%@   ·   状态：%@", d[@"zone"] ?: @"—", NMBackend(d[@"state"]) ?: @"—")),
      note(F(@"IP 地址：%@", d[@"ip"] ?: @"—")),
      nil];
  if ([d[@"wifi"] length])
    [info addObject:note(F(@"无线接口：%@", d[@"wifi"]))];
  [self add:panel(info)];

  // p2 Full Device Behavior Profile Card
  UIView *(^kvRow)(NSString *, NSString *, UIColor *) = ^UIView *(NSString *k, NSString *v, UIColor *vc) {
    UILabel *vl = label(v ?: @"—", UIFontTextStyleSubheadline, vc ?: UIColor.labelColor);
    vl.textAlignment = NSTextAlignmentRight;
    return hstack(@[
      label(k, UIFontTextStyleSubheadline, UIColor.secondaryLabelColor),
      [UIView new],
      vl
    ], 8);
  };

  NSArray *topSvcs = arr(pf[@"top_services"]);
  NSMutableArray *trSvcs = [NSMutableArray arrayWithCapacity:topSvcs.count];
  for (NSString *sv in topSvcs)
    [trSvcs addObject:NMBackend(sv)];
  NSString *svcText = trSvcs.count ? [trSvcs componentsJoinedByString:NMIsEnglish() ? @", " : @"、"] : L(@"正在积累画像…");
  [self add:panel(@[
          hstack(@[
            label(@"设备行为画像", UIFontTextStyleHeadline, nil),
            [UIView new],
            pill(F(@"风险等级：%@", NMBackend(riskLv)), riskColor(riskLv))
          ], 8),
          kvRow(@"首次接入", pf[@"first_seen_date"] ?: L(@"今日"), nil),
          divider(),
          kvRow(@"历史在线时间", F(@"%.1f 小时", num(pf[@"online_hours"])), nil),
          divider(),
          kvRow(@"日均下载", sizeText(pf[@"daily_down_bytes"]), tint()),
          divider(),
          kvRow(@"日均上传", sizeText(pf[@"daily_up_bytes"]), tint()),
          divider(),
          kvRow(@"常用连接时间", NMBackend(pf[@"usual_hours"]) ?: L(@"样本积累中"), nil),
          divider(),
          kvRow(@"常见连接目标", svcText, nil),
          divider(),
          kvRow(@"近 30 天新增外部目标", F(@"%.0f 个", num(pf[@"new_targets_30d"])), nil)
        ])];

  NSString *winName = @[ @"近 1 小时", @"近 24 小时", @"近 7 天" ][_windowIndex];
  [self add:panel(@[
          label(F(@"%@流量", winName), UIFontTextStyleHeadline, nil),
          label(F(@"↓ %@    ↑ %@", sizeText(t[@"Down"]), sizeText(t[@"Up"])),
                UIFontTextStyleTitle3, tint()),
          note(F(@"最近周期：↓ %@  ↑ %@  ·  活跃连接 %.0f 条",
                 sizeText(d[@"Down"]), sizeText(d[@"Up"]), num(d[@"Links"])))
        ])];

  NSDictionary *bl = dict(_detailBaseline);
  if (bl.count) {
    BOOL ready = [bl[@"ready"] boolValue];
    NSString *blLine =
        ready ? F(@"15 分钟上传中位 %.2f MB（已建模 %.0f 个窗口）",
                  num(bl[@"median_up_mb"]), num(bl[@"windows"]))
              : F(@"基线学习中（已积累 %.0f / 7 个 15 分钟窗口）",
                  num(bl[@"windows"]));
    if (num(bl[@"link_p95"]) > 0)
      blLine = F(@"%@\n常见并发连接 P95：%.0f 条", blLine, num(bl[@"link_p95"]));
    [self add:panel(@[
            label(@"上传与并发基线", UIFontTextStyleHeadline, nil),
            note(blLine)
          ])];
  }

  // Recent Observed External Targets (Local Only)
  NSArray *rTargets = arr(pf[@"recent_targets"]);
  if (rTargets.count) {
    NSMutableArray *tRows = [NSMutableArray arrayWithObject:hstack(@[
        label(@"近期外部连接目标", UIFontTextStyleHeadline, nil),
        [UIView new],
        pill(F(@"%lu 项", (unsigned long)rTargets.count), UIColor.systemBlueColor)
      ], 8)];
    for (NSUInteger i = 0; i < MIN(rTargets.count, (NSUInteger)6); i++) {
      NSDictionary *rt = rTargets[i];
      if (i > 0)
        [tRows addObject:divider()];
      NSString *addr = [rt[@"dst_ip"] length] ? rt[@"dst_ip"] : (rt[@"host"] ?: @"—");
      NSString *svc = [rt[@"service"] length] ? NMBackend(rt[@"service"]) : L(@"未知外部");
      NSString *th = rt[@"threat_hits"] ?: @"";
      NSMutableArray *rTop = [NSMutableArray arrayWithObjects:
          label(F(@"%@:%@ (%@)", addr, rt[@"dst_port"] ?: @"0", rt[@"proto"] ?: @"TCP"),
                UIFontTextStyleFootnote, UIColor.labelColor),
          [UIView new],
          pill(th.length ? L(@"情报命中") : svc,
               th.length ? UIColor.systemRedColor
                         : (![rt[@"service"] length] ? UIColor.systemOrangeColor : tint())),
          nil];
      [tRows addObject:hstack(rTop, 6)];
      [tRows addObject:label(F(@"累计 %.0f 次  ·  ↑ %@  ↓ %@",
                               num(rt[@"hit_count"]), sizeText(rt[@"tx_bytes"]),
                               sizeText(rt[@"rx_bytes"])),
                             UIFontTextStyleCaption1, UIColor.secondaryLabelColor)];
    }
    [self add:panel(tRows)];
  }

  NSDictionary *nodes = dict(d[@"nodes"]);
  if (nodes.count) {
    NSMutableArray *nRows = [NSMutableArray
        arrayWithObject:label(@"当前挂靠 OpenClash 节点", UIFontTextStyleHeadline, nil)];
    NSArray *sortedKeys = [nodes keysSortedByValueUsingComparator:^NSComparisonResult(id a, id b) {
      return [b compare:a];
    }];
    for (NSString *nk in sortedKeys) {
      [nRows addObject:hstack(@[
               pill(nodeDisplayName(nk), nodeColor(nk)),
               [UIView new],
               note(F(@"%@ 条连接", nodes[nk]))
             ], 8)];
    }
    [self add:panel(nRows)];
  }

  NSDictionary *routes = dict(d[@"routes"]);
  if (routes.count) {
    NSMutableArray *rLines =
        [NSMutableArray arrayWithObject:label(@"策略分流明细", UIFontTextStyleHeadline, nil)];
    for (NSString *rk in routes)
      [rLines addObject:note(F(@"%@  × %@", shortGroup(rk), routes[rk]))];
    [self add:panel(rLines)];
  }

  NSMutableArray *actBtns = [NSMutableArray array];
  if ([d[@"known"] boolValue] && _detailFresh) {
    long long start = _detailStamp - [@[ @1, @24, @168 ][_windowIndex] longLongValue] * 3600;
    [actBtns addObject:makeButton(@"AI 诊断", @"cpu", YES, YES, nil, ^{
               Monitor *m = [Monitor new];
               m.title = d[@"name"];
               m.page = 3;
               m.hidesBottomBarWhenPushed = YES;
               [w.navigationController pushViewController:m animated:YES];
               [m submitQuestion:F(@"follow/%lld/%lld/%@/devices", start,
                                   w.detailStamp, key)];
             })];
    if (_detailRoutine.length) {
      [actBtns addObject:makeButton(F(@"结束%@", _detailRoutine), @"xmark.circle",
                                    NO, YES, nil, ^{
                                      [w manage:@"routine" item:key value:@""];
                                      w.detailRoutine = nil;
                                      [w renderDeviceDetail];
                                    })];
    } else {
      UIButton *actBtn = makeButton(@"标记活动", @"clock", NO, YES, nil, nil);
      NSMutableArray *acts = [NSMutableArray array];
      for (NSString *item in @[ @"备份", @"游戏更新", @"摄像头" ]) {
        [acts addObject:[UIAction actionWithTitle:L(item)
                                            image:nil
                                       identifier:nil
                                          handler:^(__kindof UIAction *a) {
                                            [w manage:@"routine"
                                                 item:key
                                                value:item];
                                            w.detailRoutine = item;
                                            [w renderDeviceDetail];
                                          }]];
      }
      actBtn.menu = [UIMenu menuWithTitle:L(@"标记 1 小时正常活动") children:acts];
      actBtn.showsMenuAsPrimaryAction = YES;
      [actBtns addObject:actBtn];
    }
  }
  [actBtns addObject:makeButton(@"备注", @"pencil", NO, YES, nil, ^{
             [w prompt:@"修改设备备注"
                   hint:@"留空可恢复默认名称"
                 secure:NO
                   then:^(NSString *v) {
                     [w manage:@"rename" item:key value:v];
                     if (v.length)
                       w.title = v;
                   }];
           })];
  UIStackView *bar = hstack(actBtns, 8);
  bar.distribution = UIStackViewDistributionFillEqually;
  [self add:bar];

  // Controlled Security Response bar (p1 + p3)
  if ([d[@"known"] boolValue]) {
    if (restricted) {
      [self add:makeButton(F(@"解除临时限网（剩余 %ld 分钟）", (long)remMin),
                           @"lock.open", YES, NO, UIColor.systemGreenColor, ^{
                             [w confirm:@"解除临时联网限制"
                                message:F(@"立即恢复「%@」的外网连接？", d[@"name"] ?: @"该设备")
                                 action:@"立即解除"
                            destructive:NO
                                   then:^{
                                     [w manage:@"unrestrict" item:key value:@""];
                                     NSMutableDictionary *mp = [dict(w.detailProfile) mutableCopy];
                                     mp[@"restricted"] = @NO;
                                     mp[@"restrict_until_s"] = @0;
                                     w.detailProfile = mp;
                                     [w renderDeviceDetail];
                                   }];
                           })];
    } else {
      UIButton *guardBtn = makeButton(@"临时限制联网（受控响应）", @"hand.raised.fill",
                                      NO, NO, UIColor.systemRedColor, nil);
      NSMutableArray *durs = [NSMutableArray array];
      for (NSNumber *mins in @[ @15, @30, @60 ]) {
        [durs addObject:[UIAction actionWithTitle:F(@"限制外网 %@ 分钟（到期自动恢复）", mins)
                                            image:nil
                                       identifier:nil
                                          handler:^(__kindof UIAction *a) {
                                            [w confirm:@"确认临时限制联网"
                                               message:F(@"将暂时拦截「%@（%@）」的外网访问 %@ 分钟（局域网保持畅通，到期内核自动释放）。",
                                                         d[@"name"] ?: @"该设备", d[@"ip"] ?: @"", mins)
                                                action:@"确认限制"
                                           destructive:YES
                                                  then:^{
                                                    [w manage:@"restrict"
                                                         item:key
                                                        value:F(@"%@", mins)];
                                                    NSMutableDictionary *mp = [dict(w.detailProfile) mutableCopy];
                                                    mp[@"restricted"] = @YES;
                                                    mp[@"restrict_until_s"] = @(nowS + mins.longLongValue * 60);
                                                    w.detailProfile = mp;
                                                    [w renderDeviceDetail];
                                                  }];
                                          }]];
      }
      guardBtn.menu = [UIMenu menuWithTitle:L(@"选择受控限网时长") children:durs];
      guardBtn.showsMenuAsPrimaryAction = YES;
      [self add:guardBtn];
    }
  }
}

// MARK: - Page 9: Incident Investigation Page (p3 Forensic Table + Ask AI + Controlled Response)
- (void)openInvestigation:(NSDictionary *)inc {
  NSDictionary *invMap = dict(_model[@"investigations"]);
  NSDictionary *inv = dict(invMap[inc[@"id"] ?: @""]);
  Monitor *m = [Monitor new];
  m.page = 9;
  m.title = [inv[@"incident_no"] length] ? F(@"Incident %@", inv[@"incident_no"]) : L(@"事件调查");
  m.detailIncident = inc;
  m.detailInvestigation = inv;
  m.hidesBottomBarWhenPushed = YES;
  [self.navigationController pushViewController:m animated:YES];
}

- (void)renderInvestigation {
  __weak Monitor *w = self;
  [self clear];
  NSDictionary *inc = _detailIncident ?: @{};
  NSDictionary *inv = _detailInvestigation ?: @{};
  NSArray *cp = eventCopy(inc);
  NSString *incID = inc[@"id"] ?: @"";
  NSString *riskLv = inv[@"risk_level"] ?: @"低";
  NSString *devLabel = [inv[@"device_label"] length] ? NMBackend(inv[@"device_label"]) : eventDevice(inc);
  NSString *devTag = inv[@"device_tag"] ?: @"";
  BOOL canRestrict = [inv[@"can_restrict"] boolValue] && devTag.length == 12;
  long long nowS = (long long)[[NSDate date] timeIntervalSince1970];
  long long untilS = (long long)num(inv[@"restrict_until_s"]);
  BOOL restricted = [inv[@"device_restricted"] boolValue] && untilS > nowS;
  NSInteger remMin = restricted ? MAX(1, (NSInteger)((untilS - nowS + 59) / 60)) : 0;

  UIColor *g1, *g2, *accent;
  if ([riskLv isEqual:@"高"]) {
    g1 = [UIColor colorWithRed:.24 green:.05 blue:.08 alpha:1];
    g2 = [UIColor colorWithRed:.38 green:.10 blue:.14 alpha:1];
    accent = [UIColor colorWithRed:1.0 green:.38 blue:.40 alpha:1];
  } else if ([riskLv isEqual:@"中高"] || [riskLv isEqual:@"中"]) {
    g1 = [UIColor colorWithRed:.20 green:.11 blue:.04 alpha:1];
    g2 = [UIColor colorWithRed:.31 green:.18 blue:.07 alpha:1];
    accent = [UIColor colorWithRed:1.0 green:.70 blue:.24 alpha:1];
  } else {
    g1 = [UIColor colorWithRed:.04 green:.14 blue:.20 alpha:1];
    g2 = [UIColor colorWithRed:.06 green:.24 blue:.28 alpha:1];
    accent = [UIColor colorWithRed:.24 green:.92 blue:.78 alpha:1];
  }

  NSString *incNo = [inv[@"incident_no"] length] ? inv[@"incident_no"] : @"#0001";
  [self add:[GradientCard cardFrom:g1 to:g2 border:accent views:@[
    hstack(@[
      pill(F(@"Incident %@", incNo), accent),
      pill(F(@"风险：%@", NMBackend(riskLv)), [riskLv isEqual:@"高"] ? [UIColor colorWithRed:1 green:.45 blue:.45 alpha:1] : accent),
      [UIView new],
      label(clockText(inc[@"end_utc_s"] ?: inc[@"start_utc_s"]), UIFontTextStyleCaption1,
            [UIColor.whiteColor colorWithAlphaComponent:.78])
    ], 6),
    label(cp[0], UIFontTextStyleTitle3, UIColor.whiteColor),
    label(F(@"设备：%@", devLabel), UIFontTextStyleSubheadline, [UIColor.whiteColor colorWithAlphaComponent:.88]),
    label((!NMIsEnglish() && [inc[@"summary_local"] length]) ? inc[@"summary_local"] : cp[1], UIFontTextStyleFootnote, [UIColor.whiteColor colorWithAlphaComponent:.78])
  ]]];

  // p3 10-Row Forensic Investigation Table
  UIView *(^fRow)(NSString *, NSString *, UIColor *) = ^UIView *(NSString *k, NSString *v, UIColor *vc) {
    UILabel *vl = label(v ?: @"—", UIFontTextStyleSubheadline, vc ?: UIColor.labelColor);
    vl.textAlignment = NSTextAlignmentRight;
    return hstack(@[
      label(k, UIFontTextStyleSubheadline, UIColor.secondaryLabelColor),
      [UIView new],
      vl
    ], 10);
  };

  BOOL hasTarget = [inv[@"has_target"] boolValue];
  NSString *dstDisp = inv[@"dst_ip"] ?: @"—";
  if ([inv[@"service"] length] && ![inv[@"service"] isEqual:@"—"])
    dstDisp = NMIsEnglish() ? F(@"%@ (%@)", dstDisp, NMBackend(inv[@"service"]))
                            : F(@"%@（%@）", dstDisp, inv[@"service"]);
  BOOL thHit = arr(inv[@"threat_sources"]).count > 0;
  NSString *portDisp = num(inv[@"dst_port"]) > 0 ? F(@"%.0f", num(inv[@"dst_port"])) : @"—";

  [self add:panel(@[
          hstack(@[
            label(@"连接取证与行为分析", UIFontTextStyleHeadline, nil),
            [UIView new],
            pill(NMBackend(inv[@"risk_judgment"]) ?: L(@"常规观察"), riskColor(riskLv))
          ], 8),
          fRow(@"目标 IP", dstDisp, nil),
          divider(),
          fRow(@"目标端口", portDisp, nil),
          divider(),
          fRow(@"传输协议", inv[@"proto"] ?: @"—", nil),
          divider(),
          fRow(@"首次出现", NMBackend(inv[@"first_seen_text"]) ?: @"—", nil),
          divider(),
          fRow(@"连接次数", num(inv[@"hit_count"]) > 0 ? F(@"%.0f 次", num(inv[@"hit_count"])) : @"—", nil),
          divider(),
          fRow(@"累计上传", hasTarget ? sizeText(inv[@"tx_bytes"]) : @"—",
               num(inv[@"tx_bytes"]) >= 50 * 1048576 ? UIColor.systemOrangeColor : tint()),
          divider(),
          fRow(@"累计下载", hasTarget ? sizeText(inv[@"rx_bytes"]) : @"—", nil),
          divider(),
          fRow(@"历史行为", NMBackend(inv[@"history_behavior"]) ?: L(@"暂无记录"), nil),
          divider(),
          fRow(@"威胁情报", NMBackend(inv[@"threat_intel"]) ?: L(@"暂无记录"), thHit ? UIColor.systemRedColor : UIColor.secondaryLabelColor),
          divider(),
          fRow(@"风险判断", NMBackend(inv[@"risk_judgment"]) ?: L(@"常规观察"), riskColor(riskLv))
        ])];

  // p3 Primary Action: Ask AI "这个连接有没有可能是木马？"
  [self add:panel(@[
          label(@"AI 深度取证研判", UIFontTextStyleHeadline, nil),
          note(@"结合历史行为、流量统计、端口协议、本地威胁情报与同设备关联事件，明确区分「已确认的事实」与「推测」。"),
          makeButton(@"问 AI：这个连接有没有可能是木马？", @"waveform.and.magnifyingglass", YES, NO, nil, ^{
            Monitor *m = [Monitor new];
            m.title = L(@"AI 安全研判");
            m.page = 3;
            m.hidesBottomBarWhenPushed = YES;
            m.lastMethod = @"trigger_ai_explain";
            m.lastArgs = @{@"incident_id" : incID, @"question" : @"这个连接有没有可能是木马？"};
            m.reviewIncidentID = incID;
            m.reviewUserLabel = inc[@"user_label"] ?: @"";
            m.pendingQuestion = @"这个连接有没有可能是木马？";
            [w.navigationController pushViewController:m animated:YES];
            [m ask];
          }),
          makeButton(@"常规事件解读", @"doc.text.magnifyingglass", NO, YES, nil, ^{
            Monitor *m = [Monitor new];
            m.title = L(@"事件分析");
            m.page = 3;
            m.hidesBottomBarWhenPushed = YES;
            m.lastMethod = @"trigger_ai_explain";
            m.lastArgs = @{@"incident_id" : incID};
            m.reviewIncidentID = incID;
            m.reviewUserLabel = inc[@"user_label"] ?: @"";
            m.pendingQuestion = F(@"分析事件：%@（%@）", cp[0], devLabel);
            [w.navigationController pushViewController:m animated:YES];
            [m ask];
          })
        ])];

  // Controlled Security Response + Manual Review Bar
  NSMutableArray *ctrlRows = [NSMutableArray array];
  if (canRestrict) {
    if (restricted) {
      [ctrlRows addObject:makeButton(F(@"解除临时限网（剩余 %ld 分钟）", (long)remMin),
                                     @"lock.open", YES, NO, UIColor.systemGreenColor, ^{
                                       [w confirm:@"解除临时联网限制"
                                          message:F(@"立即恢复「%@」的外网访问？", devLabel)
                                           action:@"解除限制"
                                      destructive:NO
                                             then:^{
                                               [w manage:@"unrestrict" item:devTag value:@""];
                                               NSMutableDictionary *mi = [inv mutableCopy];
                                               mi[@"device_restricted"] = @NO;
                                               mi[@"restrict_until_s"] = @0;
                                               w.detailInvestigation = mi;
                                               [w renderInvestigation];
                                             }];
                                     })];
    } else {
      UIButton *rstBtn = makeButton(@"临时限制联网", @"hand.raised.fill", NO, NO, UIColor.systemRedColor, nil);
      NSMutableArray *durs = [NSMutableArray array];
      for (NSNumber *mins in @[ @15, @30, @60 ]) {
        [durs addObject:[UIAction actionWithTitle:F(@"限制外网 %@ 分钟（到期自动恢复）", mins)
                                            image:nil
                                       identifier:nil
                                          handler:^(__kindof UIAction *a) {
                                            [w confirm:@"确认临时限制联网"
                                               message:F(@"将暂时拦截「%@（%@）」的外网访问 %@ 分钟（局域网保持通信，到期内核自动解除）。",
                                                         devLabel, inv[@"device_ip"] ?: @"", mins)
                                                action:@"确认限制"
                                           destructive:YES
                                                  then:^{
                                                    [w manage:@"restrict"
                                                         item:devTag
                                                        value:F(@"%@|%@", mins, incID)];
                                                    NSMutableDictionary *mi = [inv mutableCopy];
                                                    mi[@"device_restricted"] = @YES;
                                                    mi[@"restrict_until_s"] = @(nowS + mins.longLongValue * 60);
                                                    w.detailInvestigation = mi;
                                                    [w renderInvestigation];
                                                  }];
                                          }]];
      }
      rstBtn.menu = [UIMenu menuWithTitle:L(@"受控安全响应") children:durs];
      rstBtn.showsMenuAsPrimaryAction = YES;
      [ctrlRows addObject:rstBtn];
    }
  }
  BOOL isNorm = [inc[@"user_label"] isEqual:@"正常"];
  BOOL isPend = [inc[@"user_label"] isEqual:@"排查中"];
  UIStackView *revBar = hstack(@[
    makeButton(isNorm ? @"已标为正常" : @"标为正常", @"checkmark.circle", isNorm, YES, UIColor.systemGreenColor, ^{
      NSString *nv = isNorm ? @"" : @"正常";
      [w manage:@"review" item:incID value:nv];
      NSMutableDictionary *mInc = [inc mutableCopy];
      mInc[@"user_label"] = nv;
      w.detailIncident = mInc;
      [w renderInvestigation];
    }),
    makeButton(isPend ? @"已标待核实" : @"标为待核实", @"flag", isPend, YES, UIColor.systemOrangeColor, ^{
      NSString *nv = isPend ? @"" : @"排查中";
      [w manage:@"review" item:incID value:nv];
      NSMutableDictionary *mInc = [inc mutableCopy];
      mInc[@"user_label"] = nv;
      w.detailIncident = mInc;
      [w renderInvestigation];
    })
  ], 10);
  revBar.distribution = UIStackViewDistributionFillEqually;
  [ctrlRows addObject:revBar];
  [self add:panel(ctrlRows)];
}

// MARK: - Tab 3: 事件 (Events)
- (void)applyEventFilter {
  NSMutableArray *out = [NSMutableArray array];
  for (NSDictionary *e in _eventRows) {
    NSString *st = e[@"user_label"] ?: @"";
    if (_eventFilter == 1 && [st isEqual:@"正常"])
      continue;
    if (_eventFilter == 2 && ![st isEqual:@"正常"])
      continue;
    [out addObject:e];
  }
  _filteredEvents = out;
  UILabel *empty =
      label(_eventFilter == 1 ? @"暂无待处理事件" : @"暂无事件记录",
            UIFontTextStyleBody, UIColor.secondaryLabelColor);
  empty.textAlignment = NSTextAlignmentCenter;
  _eventTable.backgroundView = _filteredEvents.count ? nil : empty;
  [_eventTable reloadData];
}
- (void)events {
  __weak Monitor *w = self;
  _eventRows = arr(_model[@"live_incidents"]);
  _scroll.hidden = YES;
  _eventTable.hidden = NO;

  UIView *hdr = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 320, 56)];
  UIView *seg = [self selector:@[ @"全部", @"待处理", @"已正常" ]
                         index:_eventFilter
                        change:^(NSInteger i) {
                          w.eventFilter = i;
                          [w applyEventFilter];
                        }];
  seg.translatesAutoresizingMaskIntoConstraints = NO;
  [hdr addSubview:seg];
  [NSLayoutConstraint activateConstraints:@[
    [seg.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor constant:16],
    [seg.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor constant:-16],
    [seg.centerYAnchor constraintEqualToAnchor:hdr.centerYAnchor]
  ]];
  _eventTable.tableHeaderView = hdr;

  UILabel *ftr =
      label(@"点按进入事件调查详情，左滑可快速分析或标记", UIFontTextStyleCaption1,
            UIColor.secondaryLabelColor);
  ftr.textAlignment = NSTextAlignmentCenter;
  ftr.frame = CGRectMake(0, 0, 320, 34);
  _eventTable.tableFooterView = _eventRows.count ? ftr : nil;

  [self applyEventFilter];
}
- (NSInteger)tableView:(UITableView *)table
 numberOfRowsInSection:(NSInteger)section {
  return _filteredEvents.count;
}
- (NSArray *)titlesForEvent:(NSDictionary *)e {
  return @[
    L(@"分析"),
    [e[@"user_label"] isEqual:@"正常"] ? L(@"撤销正常") : L(@"正常"),
    [e[@"user_label"] isEqual:@"排查中"] ? L(@"取消待核实") : L(@"待核实")
  ];
}
- (void)eventAction:(NSInteger)i event:(NSDictionary *)e {
  if (!i) {
    Monitor *m = [Monitor new];
    m.title = L(@"事件分析");
    m.page = 3;
    m.hidesBottomBarWhenPushed = YES;
    m.lastMethod = @"trigger_ai_explain";
    m.lastArgs = @{@"incident_id" : e[@"id"]};
    m.reviewIncidentID = e[@"id"];
    m.reviewUserLabel = e[@"user_label"] ?: @"";
    m.pendingQuestion = F(@"分析事件：%@（%@）", eventCopy(e)[0], eventDevice(e));
    [self.navigationController pushViewController:m animated:YES];
    [m ask];
  } else {
    NSString *value = i == 1 ? @"正常" : @"排查中";
    [self manage:@"review"
            item:e[@"id"]
           value:[e[@"user_label"] isEqual:value] ? @"" : value];
  }
}
- (void)tableView:(UITableView *)table didSelectRowAtIndexPath:(NSIndexPath *)path {
  [table deselectRowAtIndexPath:path animated:YES];
  if (path.row < (NSInteger)_filteredEvents.count)
    [self openInvestigation:_filteredEvents[path.row]];
}
- (UITableViewCell *)tableView:(UITableView *)table
         cellForRowAtIndexPath:(NSIndexPath *)path {
  NMEventCell *cell =
      [table dequeueReusableCellWithIdentifier:@"event" forIndexPath:path];
  NSDictionary *event = _filteredEvents[path.row];
  [cell displayEvent:event];
  __weak Monitor *w = self;
  NSArray *titles = [self titlesForEvent:event];
  NSMutableArray *actions = [NSMutableArray array];
  for (NSInteger i = 0; i < 3; i++) {
    [actions
        addObject:[[UIAccessibilityCustomAction alloc]
                      initWithName:titles[i]
                     actionHandler:^BOOL(UIAccessibilityCustomAction *action) {
                       [w eventAction:i event:event];
                       return YES;
                     }]];
  }
  cell.accessibilityCustomActions = actions;
  return cell;
}
- (UISwipeActionsConfiguration *)tableView:(UITableView *)table
    trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)path {
  NSDictionary *event = _filteredEvents[path.row];
  NSArray *titles = [self titlesForEvent:event];
  __weak Monitor *w = self;
  NSMutableArray *actions = [NSMutableArray array];
  for (NSInteger i = 0; i < 3; i++) {
    UIContextualAction *action = [UIContextualAction
        contextualActionWithStyle:UIContextualActionStyleNormal
                            title:titles[i]
                          handler:^(UIContextualAction *a, UIView *source,
                                    void (^done)(BOOL)) {
                            done(YES);
                            [w eventAction:i event:event];
                          }];
    action.backgroundColor = @[
      UIColor.systemBlueColor, UIColor.systemGreenColor,
      UIColor.systemOrangeColor
    ][i];
    [actions addObject:action];
  }
  UISwipeActionsConfiguration *config =
      [UISwipeActionsConfiguration configurationWithActions:actions];
  config.performsFirstActionWithFullSwipe = NO;
  return config;
}

// MARK: - Tab 4: 问答 (AI Chat)
- (NSString *)displayQuestionText {
  if (_pendingQuestion.length)
    return _pendingQuestion;
  NSString *q = _lastArgs[@"question"];
  if ([q hasPrefix:@"follow/"]) {
    return @{
      @"devices" : @"查看该时段设备流量",
      @"wan" : @"查看该时段全屋用量",
      @"events" : @"查看该时段关联事件",
      @"paths" : @"查看该时段出口线路"
    }[q.lastPathComponent] ?: @"延伸查询";
  }
  return q ?: @"事件分析";
}
- (void)scrollChatToBottom {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.view layoutIfNeeded];
    CGFloat maxY = MAX(-self.scroll.adjustedContentInset.top,
                       self.scroll.contentSize.height -
                           CGRectGetHeight(self.scroll.bounds) +
                           self.scroll.adjustedContentInset.bottom);
    [self.scroll setContentOffset:CGPointMake(0, maxY) animated:YES];
  });
}
- (void)finishAnalysis:(NSDictionary *)result error:(NSString *)error {
  _busy = NO;
  _chatSend.enabled = YES;
  NSDictionary *res =
      result ?: @{@"answer" : @{@"summary" : error ?: @"分析失败，请稍后重试。"}};
  _answer = res;
  NSString *qText = [self displayQuestionText];
  _pendingQuestion = nil;
  [_chatHistory addObject:@{@"q" : qText, @"res" : res}];
  if (_chatHistory.count > 20)
    [_chatHistory removeObjectAtIndex:0];
  [self questions];
  [self scrollChatToBottom];
  if (UIAccessibilityIsVoiceOverRunning())
    UIAccessibilityPostNotification(
        UIAccessibilityAnnouncementNotification,
        res[@"mobile_summary"] ?: res[@"answer"][@"summary"]);
}
- (void)ask {
  if (_busy)
    return;
  _busy = YES;
  _chatSend.enabled = NO;
  [self.view endEditing:YES];
  [self questions];
  [self scrollChatToBottom];
  NSMutableDictionary *callArgs = [_lastArgs mutableCopy] ?: [NSMutableDictionary dictionary];
  callArgs[@"lang"] = NMIsEnglish() ? @"en" : @"zh";
  [Gateway.shared
       call:_lastMethod
       args:callArgs
      reply:^(NSDictionary *d, NSString *e) {
        if ([d[@"job_id"] isKindOfClass:NSString.class] && [d[@"job_id"] length])
          [self pollJob:d[@"job_id"] remaining:40 first:YES];
        else
          [self finishAnalysis:d[@"answer"] ? d : nil error:e];
      }];
}
- (void)pollJob:(NSString *)key remaining:(NSInteger)n first:(BOOL)first {
  if (n <= 0) {
    [self finishAnalysis:nil error:@"分析超时，请稍后再试。"];
    return;
  }
  int64_t delayNs = first ? (int64_t)(0.6 * NSEC_PER_SEC) : (int64_t)(1.0 * NSEC_PER_SEC);
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delayNs),
                 dispatch_get_main_queue(), ^{
                   [Gateway.shared
                        call:@"ai_job"
                        args:@{@"job_id" : key}
                       reply:^(NSDictionary *d, NSString *e) {
                         if (e || [d[@"status"] isEqual:@"failed"])
                           [self finishAnalysis:nil error:e];
                         else if ([d[@"result"] isKindOfClass:NSDictionary.class]) {
                           self.previousJob = key;
                           [self finishAnalysis:d[@"result"] error:nil];
                         }
                         else
                           [self pollJob:key remaining:n - 1 first:NO];
                       }];
                 });
}
- (void)submitQuestion:(NSString *)question {
  NSString *q = [question
      stringByTrimmingCharactersInSet:NSCharacterSet
                                          .whitespaceAndNewlineCharacterSet];
  if (_busy || !q.length)
    return;
  _pendingQuestion = nil;
  _lastMethod = @"trigger_ai_ask";
  NSMutableDictionary *args = [@{@"question" : q} mutableCopy];
  if (_chatHistory.count && _previousJob.length)
    args[@"previous_job"] = _previousJob;
  if (_reviewIncidentID.length && ![q hasPrefix:@"follow/"])
    args[@"incident_id"] = _reviewIncidentID;
  _lastArgs = args;
  [self ask];
}
- (void)clearChat {
  _previousJob = nil;
  [_chatHistory removeAllObjects];
  _answer = nil;
  _lastArgs = nil;
  _lastMethod = nil;
  _pendingQuestion = nil;
  [self questions];
}
- (UIView *)userBubble:(NSString *)text {
  UILabel *l = label(text, UIFontTextStyleBody, UIColor.labelColor);
  UIStackView *bubble = stack(@[ l ]);
  bubble.backgroundColor = [tint() colorWithAlphaComponent:.18];
  bubble.layer.cornerRadius = 18;
  bubble.layer.cornerCurve = kCACornerCurveContinuous;
  bubble.layoutMarginsRelativeArrangement = YES;
  bubble.directionalLayoutMargins = NSDirectionalEdgeInsetsMake(10, 14, 10, 14);
  UIView *spacer = [UIView new];
  [spacer setContentHuggingPriority:UILayoutPriorityDefaultLow
                            forAxis:UILayoutConstraintAxisHorizontal];
  return hstack(@[ spacer, bubble ], 8);
}
- (UIView *)replyCard:(NSDictionary *)res
             isLatest:(BOOL)isLatest
          allowReview:(BOOL)allowReview {
  __weak Monitor *w = self;
  NSDictionary *ans = dict(res[@"answer"]);
  NSString *text = res[@"mobile_summary"];
  if (!text.length)
    text = ans[@"summary"];
  if (!text.length)
    text = @"暂无可用分析结果。";

  NSMutableArray *rows = [NSMutableArray array];
  NSString *devName = res[@"local_device"];
  if (devName.length) {
    [rows addObject:hstack(@[ pill(devName, tint()), [UIView new] ], 6)];
  }

  if ([res[@"intent"] isEqual:@"event_destinations"]) {
    UILabel *addresses = label(text, UIFontTextStyleSubheadline, UIColor.labelColor);
    addresses.numberOfLines = 0;
    addresses.lineBreakMode = NSLineBreakByCharWrapping;
    [rows addObject:addresses];
    UIButton *copyList = makeButton(@"复制地址", @"doc.on.doc", NO, YES, tint(), ^{
      UIPasteboard.generalPasteboard.string = text;
      [w message:NML(@"已复制地址列表")];
    });
    [rows addObject:hstack(@[ copyList, [UIView new] ], 8)];
  } else {
    [rows addObject:bodyParagraph(text)];

    NSString *nextCheck = ans[@"next_check"];
    if (nextCheck.length && ![nextCheck isEqual:text] &&
        ![text containsString:nextCheck]) {
      [rows addObject:divider()];
      [rows addObject:label(@"建议操作", UIFontTextStyleCaption1, tint())];
      [rows addObject:note(nextCheck)];
    }

    NSArray *alts = arr(ans[@"alternatives"]);
    if (alts.count) {
      NSMutableArray *lines = [NSMutableArray array];
      for (id item in alts)
        if ([item isKindOfClass:NSString.class] && [item length])
          [lines addObject:F(@"• %@", item)];
      if (lines.count) {
        [rows addObject:label(@"其他参考", UIFontTextStyleCaption1,
                              UIColor.secondaryLabelColor)];
        [rows addObject:label([lines componentsJoinedByString:@"\n"],
                              UIFontTextStyleFootnote,
                              UIColor.secondaryLabelColor)];
      }
    }
  }

  if (allowReview && _reviewIncidentID.length) {
    BOOL isNorm = [_reviewUserLabel isEqual:@"正常"];
    BOOL isPend = [_reviewUserLabel isEqual:@"排查中"];
    UIStackView *revBar = hstack(@[
      makeButton(isNorm ? @"撤销正常" : @"标为正常", @"checkmark.circle", isNorm,
                 YES, UIColor.systemGreenColor, ^{
                   NSString *val = isNorm ? @"" : @"正常";
                   [Gateway.shared
                        call:@"manage"
                        args:@{
                          @"action" : @"review",
                          @"id" : w.reviewIncidentID,
                          @"value" : val
                        }
                       reply:^(NSDictionary *d, NSString *e) {
                         if (e) {
                           [w message:e];
                           return;
                         }
                         w.reviewUserLabel = val;
                         [w questions];
                       }];
                 }),
      makeButton(isPend ? @"取消待核实" : @"标为待核实", @"flag", isPend, YES,
                 UIColor.systemOrangeColor, ^{
                   NSString *val = isPend ? @"" : @"排查中";
                   [Gateway.shared
                        call:@"manage"
                        args:@{
                          @"action" : @"review",
                          @"id" : w.reviewIncidentID,
                          @"value" : val
                        }
                       reply:^(NSDictionary *d, NSString *e) {
                         if (e) {
                           [w message:e];
                           return;
                         }
                         w.reviewUserLabel = val;
                         [w questions];
                       }];
                 })
    ], 8);
    revBar.distribution = UIStackViewDistributionFillEqually;
    [rows addObject:divider()];
    [rows addObject:revBar];
  }

  NSArray *evs = arr(res[@"evidence_details"]);
  if (evs.count) {
    UIButton *evBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *ec = UIButtonConfiguration.plainButtonConfiguration;
    ec.title = F(@"查看 %lu 条数据依据", (unsigned long)evs.count);
    ec.image = [UIImage systemImageNamed:@"doc.text.magnifyingglass"];
    ec.imagePadding = 5;
    ec.contentInsets = NSDirectionalEdgeInsetsMake(2, 0, 2, 0);
    evBtn.configuration = ec;
    evBtn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
    [evBtn addAction:[UIAction actionWithHandler:^(__kindof UIAction *a) {
             NSMutableArray *lines = [NSMutableArray array];
             for (NSDictionary *ev in evs)
               [lines addObject:F(@"[%@] %@", ev[@"id"] ?: @"-",
                                  ev[@"summary"] ?: @"")];
             if ([ans[@"limitations"] length])
               [lines addObject:F(@"\n边界：%@", ans[@"limitations"])];
             [w message:[lines componentsJoinedByString:@"\n\n"]];
           }]
        forControlEvents:UIControlEventTouchUpInside];
    [rows addObject:evBtn];
  }

  NSDictionary *win = res[@"window"];
  if (isLatest && [win isKindOfClass:NSDictionary.class] && win[@"Start"] &&
      win[@"End"]) {
    NSMutableArray *chips = [NSMutableArray array];
    for (NSArray *pair in @[
           @[ @"设备", @"devices" ], @[ @"事件", @"events" ],
           @[ @"线路", @"paths" ], @[ @"全屋", @"wan" ]
         ]) {
      [chips addObject:makeButton(pair[0], nil, NO, YES, nil, ^{
               [w submitQuestion:F(@"follow/%@/%@/%@/%@", win[@"Start"],
                                   win[@"End"],
                                   [win[@"Tag"] length] ? win[@"Tag"] : @"-",
                                   pair[1])];
             })];
    }
    UIStackView *chipBar = hstack(chips, 6);
    chipBar.distribution = UIStackViewDistributionFillEqually;
    [rows addObject:chipBar];
  }
  return panel(rows);
}
- (void)questions {
  [self clear];
  __weak Monitor *w = self;

  BOOL showClear =
      !_busy && ((_reviewIncidentID.length && _chatHistory.count > 1) ||
                 (!_reviewIncidentID.length && _chatHistory.count > 0));
  self.navigationItem.rightBarButtonItem =
      showClear ? [[UIBarButtonItem alloc]
                      initWithImage:[UIImage systemImageNamed:@"trash"]
                              style:UIBarButtonItemStylePlain
                             target:self
                             action:@selector(clearChat)]
                : nil;

  if (!_chatHistory.count && !_busy) {
    NSArray *prompts = @[
      @[ @"今天整体正常吗？", @"今天整体正常吗？", @"checkmark.seal" ],
      @[ @"目前内存占用多少？", @"目前内存占用多少？", @"memorychip" ],
      @[ @"为什么打游戏延迟高 / 卡顿？", @"为什么现在延迟高或网速慢？", @"gamecontroller" ],
      @[ @"有没有可疑流量？", @"有没有可疑流量？", @"checkmark.shield" ],
      @[ @"谁在上传？", @"谁在上传？", @"arrow.up.circle" ],
      @[ @"现在有几台设备在线？", @"现在有几台设备在线？", @"desktopcomputer" ],
      @[ @"今天用了多少流量？", @"今天用了多少流量？", @"chart.bar" ],
      @[ @"近七天周报", @"近七天周报", @"calendar" ]
    ];
    for (NSArray *pair in prompts) {
      UIButton *b = makeButton(pair[0], pair[2], NO, NO, nil, ^{
        [w submitQuestion:pair[1]];
      });
      b.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
      [self add:b];
    }
    return;
  }

  for (NSUInteger i = 0; i < _chatHistory.count; i++) {
    NSDictionary *turn = _chatHistory[i];
    [self add:[self userBubble:turn[@"q"]]];
    [self add:[self replyCard:turn[@"res"]
                     isLatest:(i + 1 == _chatHistory.count && !_busy)
                  allowReview:(i == 0 && _reviewIncidentID.length > 0)]];
  }

  if (_busy) {
    [self add:[self userBubble:[self displayQuestionText]]];
    UIActivityIndicatorView *spinner = [[UIActivityIndicatorView alloc]
        initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    spinner.accessibilityLabel = @"正在分析";
    [spinner startAnimating];
    [self add:panel(@[ hstack(@[ spinner, note(@"正在结合实时数据分析…") ], 10) ])];
  }
}

// MARK: - Page 7: 周期报告 (Daily / Weekly / Monthly Reports)
- (void)reportView {
  __weak Monitor *w = self;
  [self add:[self selector:@[ @"日报 24h", @"周报 7天", @"月报 30天" ]
                     index:_windowIndex
                    change:^(NSInteger i) {
                      w.windowIndex = i;
                      [w refresh];
                    }]];

  NSDictionary *tr = dict(_model[@"traffic"]);
  NSDictionary *sec = dict(_model[@"security"]);
  [self add:panel(@[
          hstack(@[
            label(_model[@"label"] ?: @"网络与安全报告", UIFontTextStyleHeadline, nil),
            pill(F(@"覆盖 %.0f%%", num(tr[@"coverage_pct"])), tint())
          ], 8),
          note(F(@"%@ – %@", _model[@"start_hk"] ?: @"—", _model[@"end_hk"] ?: @"—")),
          label(F(@"↓ %@    ↑ %@", sizeText(tr[@"down_bytes"]), sizeText(tr[@"up_bytes"])),
                UIFontTextStyleTitle3, tint()),
          note(F(@"上行峰值 %@   ·   安全异常 %.0f 条   ·   新设备 %.0f 台",
                 rate(tr[@"peak_up_kbps"]), num(sec[@"security_alerts"]),
                 num(sec[@"new_device_notices"]))),
          makeButton(@"AI 解读本期报告", @"doc.text.magnifyingglass", YES, YES, nil, ^{
            NSString *q = w.windowIndex == 0 ? @"今天整体正常吗？" : @"近七天周报";
            Monitor *m = [Monitor new];
            m.title = L(@"AI 报告解读");
            m.page = 3;
            m.hidesBottomBarWhenPushed = YES;
            [w.navigationController pushViewController:m animated:YES];
            [m submitQuestion:q];
          })
        ])];

  NSArray *topDevs = arr(_model[@"top_devices"]);
  if (topDevs.count) {
    NSMutableArray *rows = [NSMutableArray
        arrayWithObject:label(@"活跃设备排行", UIFontTextStyleHeadline, nil)];
    for (NSUInteger i = 0; i < MIN(topDevs.count, (NSUInteger)6); i++) {
      NSDictionary *d = topDevs[i];
      [rows addObject:hstack(@[
               label(d[@"name"] ?: @"设备", UIFontTextStyleSubheadline, nil),
               [UIView new],
               note(F(@"↓%@ ↑%@", sizeText(d[@"down"]), sizeText(d[@"up"])))
             ], 6)];
    }
    [self add:panel(rows)];
  }

  NSArray *routes = arr(_model[@"routes"]);
  if (routes.count) {
    NSMutableArray *rows = [NSMutableArray
        arrayWithObject:label(@"出口线路质量", UIFontTextStyleHeadline, nil)];
    for (NSDictionary *rt in routes) {
      [rows addObject:label(rt[@"label"] ?: rt[@"path"], UIFontTextStyleSubheadline, nil)];
      [rows addObject:note(F(@"可用率 %.1f%% · 中位 %.0f ms · P95 %.0f ms · 失败 %.0f 次",
                             num(rt[@"availability_pct"]), num(rt[@"median_ms"]),
                             num(rt[@"p95_ms"]), num(rt[@"failures"])))];
    }
    [self add:panel(rows)];
  }
}

// MARK: - Tab 5: 安全中心 (Cool Visual Security Center)
- (void)securityCenter {
  __weak Monitor *w = self;
  NSArray *rows = arr(_model[@"live_incidents"]);
  NSArray *groups = arr(_model[@"correlated_groups"]);
  NSArray *trend = arr(_model[@"risk_trend"]);
  NSArray *rulesList = arr(_model[@"rules"]);

  NSInteger secAlerts = 0, highAlerts = 0, unrev = 0, newDevs = 0;
  NSMutableArray *attentionRows = [NSMutableArray array];
  for (NSDictionary *inc in rows) {
    NSString *r = inc[@"rule_id"] ?: @"";
    BOOL isNorm = [inc[@"user_label"] isEqual:@"正常"];
    if (!isNorm)
      unrev++;
    if ([r isEqual:@"D01"]) {
      newDevs++;
    } else if (![r isEqual:@"H01"]) {
      secAlerts++;
      if ([r isEqual:@"S02"] || [r isEqual:@"D02+S02"] || [inc[@"severity"] isEqual:@"high"])
        highAlerts++;
      if (!isNorm)
        [attentionRows addObject:inc];
    }
  }

  UIColor *g1, *g2, *accent;
  NSString *heroTitle, *heroSub, *liveText;
  NSInteger alertLevel = 0;
  if (highAlerts > 0) {
    alertLevel = 2;
    g1 = [UIColor colorWithRed:.22 green:.05 blue:.08 alpha:1];
    g2 = [UIColor colorWithRed:.36 green:.10 blue:.14 alpha:1];
    accent = [UIColor colorWithRed:1.0 green:.36 blue:.38 alpha:1];
    liveText = @"LIVE · 高风险防护预警";
    heroTitle = F(@"发现 %ld 项高风险关联", (long)highAlerts);
    heroSub = @"三层防线已拦截/标记异常 · 建议立即核查";
  } else if (unrev > 0) {
    alertLevel = 1;
    g1 = [UIColor colorWithRed:.18 green:.11 blue:.05 alpha:1];
    g2 = [UIColor colorWithRed:.29 green:.17 blue:.07 alpha:1];
    accent = [UIColor colorWithRed:1.0 green:.68 blue:.24 alpha:1];
    liveText = @"LIVE · 正在保护家庭网络";
    heroTitle = F(@"守护中 · %ld 条待核实", (long)unrev);
    heroSub = @"三层防线持续运行 · 点按下方快速体检或核查";
  } else {
    alertLevel = 0;
    g1 = [UIColor colorWithRed:.03 green:.14 blue:.18 alpha:1];
    g2 = [UIColor colorWithRed:.05 green:.25 blue:.26 alpha:1];
    accent = [UIColor colorWithRed:.22 green:.95 blue:.78 alpha:1];
    liveText = @"LIVE · 三层主动防线在线";
    heroTitle = @"正在保护家庭网络";
    heroSub = @"三层防护持续运行 · 本地脱敏分析 · 零隐私外发";
  }

  ProtectionShieldView *shield = [ProtectionShieldView new];
  shield.alertLevel = alertLevel;
  shield.accent = accent;
  shield.backgroundColor = UIColor.clearColor;
  shield.opaque = NO;
  [shield.widthAnchor constraintEqualToConstant:88].active = YES;
  [shield.heightAnchor constraintEqualToConstant:96].active = YES;

  UIStackView *heroBadges = hstack(@[
    pill(F(@"告警 %ld", (long)secAlerts),
         secAlerts > 0 ? [UIColor colorWithRed:1.0 green:.68 blue:.28 alpha:1] : accent),
    pill(F(@"新设备 %ld", (long)newDevs),
         [UIColor colorWithRed:.36 green:.90 blue:.98 alpha:1]),
    pill(F(@"关联 %lu", (unsigned long)groups.count),
         groups.count ? [UIColor colorWithRed:1.0 green:.86 blue:.32 alpha:1]
                      : [UIColor.whiteColor colorWithAlphaComponent:.65]),
    [UIView new]
  ], 6);

  UIView *liveDot = [UIView new];
  liveDot.backgroundColor = accent;
  liveDot.layer.cornerRadius = 3.5;
  liveDot.layer.shadowColor = accent.CGColor;
  liveDot.layer.shadowRadius = 4;
  liveDot.layer.shadowOpacity = 0.9;
  liveDot.layer.shadowOffset = CGSizeZero;
  [liveDot.widthAnchor constraintEqualToConstant:7].active = YES;
  [liveDot.heightAnchor constraintEqualToConstant:7].active = YES;
  UILabel *liveTag = label(liveText, UIFontTextStyleCaption2,
                           [accent colorWithAlphaComponent:.95]);
  UIStackView *liveRow = hstack(@[ liveDot, liveTag, [UIView new] ], 6);

  UIStackView *heroRight = stack(@[
    liveRow,
    label(heroTitle, UIFontTextStyleTitle3, UIColor.whiteColor),
    label(heroSub, UIFontTextStyleCaption1, [UIColor.whiteColor colorWithAlphaComponent:.76]),
    heroBadges
  ]);
  heroRight.spacing = 6;

  UIStackView *heroTop = hstack(@[ shield, heroRight ], 12);
  heroTop.alignment = UIStackViewAlignmentCenter;

  UIButton *scanBtn = makeButton(@"AI 安全体检", @"waveform.and.magnifyingglass", YES, YES, accent, ^{
    [w openChatWithQuestion:@"有没有可疑流量？"];
  });
  if (highAlerts == 0) {
    UIButtonConfiguration *sc = scanBtn.configuration;
    sc.baseForegroundColor = [UIColor colorWithRed:.03 green:.09 blue:.11 alpha:1];
    scanBtn.configuration = sc;
  }
  UIStackView *heroBtns = hstack(@[
    scanBtn,
    makeButton(@"处理事件", @"bell.badge", NO, YES, UIColor.whiteColor, ^{
      [w jumpToTab:2];
    })
  ], 10);
  heroBtns.distribution = UIStackViewDistributionFillEqually;

  [self add:[GradientCard cardFrom:g1 to:g2 border:accent views:@[ heroTop, heroBtns ]]];

  // Card 2: 7-day Risk Trend Bar Chart with colored legend dots
  RiskBarChartView *barChart = [RiskBarChartView new];
  barChart.items = trend;
  barChart.backgroundColor = UIColor.clearColor;
  barChart.opaque = NO;
  [barChart.heightAnchor constraintEqualToConstant:124].active = YES;

  UIView *(^legendItem)(UIColor *, NSString *) = ^UIView *(UIColor *c, NSString *t) {
    UIView *d = [UIView new];
    d.backgroundColor = c;
    d.layer.cornerRadius = 3.5;
    [d.widthAnchor constraintEqualToConstant:7].active = YES;
    [d.heightAnchor constraintEqualToConstant:7].active = YES;
    return hstack(@[ d, label(t, UIFontTextStyleCaption2, UIColor.secondaryLabelColor) ], 4);
  };
  UIColor *alertCol = [UIColor colorWithRed:1.0 green:.46 blue:.28 alpha:1];
  UIColor *devCol = [UIColor colorWithRed:.25 green:.78 blue:.74 alpha:.9];

  [self add:panel(@[
          hstack(@[
            label(@"近 7 天风险趋势", UIFontTextStyleHeadline, nil),
            [UIView new],
            legendItem(alertCol, @"告警"),
            legendItem(devCol, @"新设备")
          ], 10),
          barChart
        ])];

  // Card 3: Cross-Event Correlation Timelines (vertical rail + AI diagnosis)
  if (groups.count) {
    NSMutableArray *cRows = [NSMutableArray arrayWithObject:hstack(@[
        label(@"跨事件关联分析", UIFontTextStyleHeadline, nil),
        pill(F(@"%lu 条合并链", (unsigned long)groups.count), UIColor.systemOrangeColor),
        [UIView new]
      ], 8)];

    for (NSUInteger gi = 0; gi < groups.count; gi++) {
      NSDictionary *grp = groups[gi];
      if (gi > 0)
        [cRows addObject:divider()];
      BOOL isHigh = [grp[@"severity"] isEqual:@"high"];
      UIColor *dotCol = isHigh ? UIColor.systemRedColor : UIColor.systemOrangeColor;
      [cRows addObject:hstack(@[
               label(grp[@"device_label"] ?: @"设备", UIFontTextStyleSubheadline, UIColor.labelColor),
               [UIView new],
               pill(F(@"%@ 条关联", grp[@"count"]), dotCol)
             ], 8)];
      NSArray *steps = arr(grp[@"steps"]);
      for (NSUInteger si = 0; si < steps.count; si++) {
        NSDictionary *st = steps[si];
        BOOL hasNext = (si + 1 < steps.count);
        UIView *railWrap = [UIView new];
        [railWrap.widthAnchor constraintEqualToConstant:12].active = YES;
        UIView *dot = [UIView new];
        dot.backgroundColor = dotCol;
        dot.layer.cornerRadius = 4;
        dot.layer.shadowColor = dotCol.CGColor;
        dot.layer.shadowRadius = 3;
        dot.layer.shadowOpacity = 0.65;
        dot.layer.shadowOffset = CGSizeZero;
        dot.translatesAutoresizingMaskIntoConstraints = NO;
        [railWrap addSubview:dot];
        [NSLayoutConstraint activateConstraints:@[
          [dot.centerXAnchor constraintEqualToAnchor:railWrap.centerXAnchor],
          [dot.topAnchor constraintEqualToAnchor:railWrap.topAnchor constant:5],
          [dot.widthAnchor constraintEqualToConstant:8],
          [dot.heightAnchor constraintEqualToConstant:8]
        ]];
        if (hasNext) {
          UIView *line = [UIView new];
          line.backgroundColor = [dotCol colorWithAlphaComponent:.35];
          line.translatesAutoresizingMaskIntoConstraints = NO;
          [railWrap addSubview:line];
          [NSLayoutConstraint activateConstraints:@[
            [line.centerXAnchor constraintEqualToAnchor:railWrap.centerXAnchor],
            [line.topAnchor constraintEqualToAnchor:dot.bottomAnchor constant:2],
            [line.bottomAnchor constraintEqualToAnchor:railWrap.bottomAnchor constant:6],
            [line.widthAnchor constraintEqualToConstant:1.5]
          ]];
        }
        NSString *uLbl = [st[@"user_label"] isEqual:@"排查中"] ? @"待核实" : (st[@"user_label"] ?: @"");
        NSMutableArray *sLine = [NSMutableArray arrayWithObjects:
            railWrap,
            label(F(@"%@  [%@] %@", st[@"time_hk"] ?: @"", st[@"rule_id"] ?: @"", st[@"title"] ?: @""),
                  UIFontTextStyleFootnote, UIColor.secondaryLabelColor),
            [UIView new],
            nil];
        if (uLbl.length)
          [sLine addObject:pill(uLbl, [uLbl isEqual:@"正常"] ? UIColor.systemGreenColor : UIColor.systemOrangeColor)];
        UIStackView *row = hstack(sLine, 8);
        row.alignment = UIStackViewAlignmentFill;
        [cRows addObject:row];
      }
      NSDictionary *lastStep = steps.lastObject;
      if ([lastStep[@"id"] length]) {
        [cRows addObject:makeButton(@"AI 研判该关联链", @"cpu", NO, YES, dotCol, ^{
                 Monitor *m = [Monitor new];
                 m.title = L(@"关联事件研判");
                 m.page = 3;
                 m.hidesBottomBarWhenPushed = YES;
                 m.lastMethod = @"trigger_ai_explain";
                 m.lastArgs = @{@"incident_id" : lastStep[@"id"]};
                 m.reviewIncidentID = lastStep[@"id"];
                 m.reviewUserLabel = lastStep[@"user_label"] ?: @"";
                 m.pendingQuestion = F(@"研判关联链：%@", grp[@"device_label"] ?: @"事件");
                 [w.navigationController pushViewController:m animated:YES];
                 [m ask];
               })];
      }
    }
    [self add:panel(cRows)];
  } else {
    [self add:panel(@[
            hstack(@[
              label(@"跨事件关联分析", UIFontTextStyleHeadline, nil),
              [UIView new],
              pill(@"无异常链", UIColor.systemGreenColor)
            ], 8),
            note(@"同一设备 2 小时内若连续触发多项异常，将自动合并为时间线并提级告警。")
          ])];
  }

  // Card 4: Three-Layer Defense Radar Matrix with glowing icon badges
  NSInteger activeRules = 0;
  for (NSDictionary *r in rulesList)
    if ([r[@"enabled_live"] boolValue])
      activeRules++;
  UIView *(^layerRow)(NSString *, NSString *, NSString *, UIColor *) =
      ^UIView *(NSString *icon, NSString *title, NSString *sub, UIColor *col) {
    UIView *badge = [UIView new];
    badge.backgroundColor = [col colorWithAlphaComponent:.16];
    badge.layer.cornerRadius = 11;
    badge.layer.cornerCurve = kCACornerCurveContinuous;
    badge.layer.borderWidth = 0.5;
    badge.layer.borderColor = [col colorWithAlphaComponent:.32].CGColor;
    [badge.widthAnchor constraintEqualToConstant:36].active = YES;
    [badge.heightAnchor constraintEqualToConstant:36].active = YES;
    UIImageView *iv = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:icon]];
    iv.tintColor = col;
    iv.contentMode = UIViewContentModeScaleAspectFit;
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    [badge addSubview:iv];
    [NSLayoutConstraint activateConstraints:@[
      [iv.centerXAnchor constraintEqualToAnchor:badge.centerXAnchor],
      [iv.centerYAnchor constraintEqualToAnchor:badge.centerYAnchor],
      [iv.widthAnchor constraintEqualToConstant:18],
      [iv.heightAnchor constraintEqualToConstant:18]
    ]];
    UIStackView *txtCol = stack(@[
      label(title, UIFontTextStyleSubheadline, UIColor.labelColor),
      label(sub, UIFontTextStyleCaption1, UIColor.secondaryLabelColor)
    ]);
    txtCol.spacing = 2;
    return hstack(@[ badge, txtCol, [UIView new], pill(@"运行中", col) ], 10);
  };

  NSDictionary *threat = dict(_model[@"threat"]);
  BOOL threatReady = [threat[@"ready"] boolValue];
  NSString *l1Sub = threatReady
      ? F(@"本地多源情报库已加载 %.0f 源 / %.0f 条恶意 IP · 绝不外发记录",
          num(threat[@"source_count"]), num(threat[@"total_count"]))
      : @"本地离线信誉引擎就绪 · 点下方按钮一键拉取开源情报库";

  UIStackView *matBtns = hstack(@[
    makeButton(@"更新情报库", @"arrow.triangle.2.circlepath", NO, YES, UIColor.systemTealColor, ^{
      [w manage:@"refresh_intel" item:@"" value:@""];
    }),
    makeButton(@"规则状态", @"list.bullet.rectangle", NO, YES, nil, ^{
      NSMutableArray *lines = [NSMutableArray array];
      for (NSDictionary *r in rulesList)
        [lines addObject:F(@"%@ %@ — %@", r[@"id"] ?: @"", NMBackend(r[@"name"]) ?: @"", NMBackend(r[@"status_label"]) ?: @"")];
      [w message:lines.count ? [lines componentsJoinedByString:@"\n"] : @"暂无规则信息"];
    })
  ], 10);
  matBtns.distribution = UIStackViewDistributionFillEqually;

  [self add:panel(@[
          hstack(@[
            label(@"三层防护矩阵", UIFontTextStyleHeadline, nil),
            [UIView new],
            pill(F(@"%ld/%lu 规则在线", (long)activeRules, (unsigned long)rulesList.count), tint())
          ], 8),
          layerRow(@"shield.lefthalf.filled", @"第一层 · 本地多源威胁情报库",
                   l1Sub, UIColor.systemTealColor),
          divider(),
          layerRow(@"waveform.path.ecg", @"第二层 · 设备行为画像监测",
                   @"新设备 · 深夜上传 · 陌生外连 · 周期心跳 · 高并发", tint()),
          divider(),
          layerRow(@"point.3.connected.trianglepath.dotted", @"第三层 · 跨事件关联与受控响应",
                   @"2 小时异常合并 · AI 取证研判 · 受控限时限网", UIColor.systemBlueColor),
          matBtns
        ])];

  // Card 5: Pending Attention Highlights (tap to open Incident Investigation!)
  if (attentionRows.count) {
    [self add:hstack(@[
            label(@"当前重点关注", UIFontTextStyleHeadline, nil),
            [UIView new],
            label(@"点按进入事件调查", UIFontTextStyleCaption1, UIColor.secondaryLabelColor)
          ], 8)];
    for (NSUInteger i = 0; i < MIN(attentionRows.count, (NSUInteger)4); i++) {
      NSDictionary *inc = attentionRows[i];
      NSArray *cp = eventCopy(inc);
      UIImageView *chev = [[UIImageView alloc]
          initWithImage:[UIImage systemImageNamed:@"chevron.right"]];
      chev.tintColor = UIColor.tertiaryLabelColor;
      [chev.widthAnchor constraintEqualToConstant:10].active = YES;
      [chev.heightAnchor constraintEqualToConstant:14].active = YES;
      [self add:[TapCard cardWithViews:@[
        hstack(@[
          stack(@[
            label(F(@"%@ · %@", cp[0], eventDevice(inc)), UIFontTextStyleSubheadline, UIColor.labelColor),
            label(F(@"%@  ·  %@", clockText(inc[@"start_utc_s"]), cp[1]),
                  UIFontTextStyleCaption1, UIColor.secondaryLabelColor)
          ]),
          [UIView new],
          chev
        ], 10)
      ] onTap:^{
        [w openInvestigation:inc];
      }]];
    }
  }
}

// MARK: - Page 8: 设置 (Settings - pushed from top-left gear button on any root tab!)
- (void)settings {
  __weak Monitor *w = self;
  NSDictionary *r = dict(_model[@"runtime"]), *a = dict(_model[@"ai"]),
               *u = dict(a[@"usage"]), *p = dict(_model[@"push"]),
               *st = dict(r[@"storage"]);

  double freeGB = num(st[@"free_bytes"]) / 1073741824.0;
  [self add:panel(@[
          hstack(@[
            label(@"OpenWrt Gateway", UIFontTextStyleTitle3, nil),
            pill([r[@"storage_ok"] boolValue] ? @"运行正常" : @"写保护",
                 [r[@"storage_ok"] boolValue] ? UIColor.systemGreenColor
                                              : UIColor.systemOrangeColor)
          ], 8),
          note(F(@"%@  ·  %@", Gateway.shared.host, r[@"version"] ?: @"—")),
          note(F(@"服务已运行 %@  ·  占用 %.1f MB",
                 durationText(num(r[@"uptime_seconds"])),
                 num(r[@"process_rss_mib"]))),
          note(F(@"存储剩余 %.2f GB  ·  已提交 %.0f 批", freeGB,
                 num(r[@"flush_count"])))
        ])];

  BOOL unlim = [a[@"unlimited"] boolValue];
  [self add:panel(@[
          hstack(@[
            label(@"模型用量", UIFontTextStyleHeadline, nil),
            unlim ? pill(@"无限额", tint()) : [UIView new]
          ], 8),
          note(F(@"模型：%@\n今日已用 %.0f 次   ·   本月 ¥%.4f",
                 a[@"model"] ?: @"—", num(u[@"daily_count"]),
                 num(u[@"month_total_committed"])))
        ])];

  BOOL pushReady = [p[@"ready"] boolValue];
  NSMutableArray *pushRows = [NSMutableArray arrayWithObjects:
      hstack(@[
        label(@"Bark 通知", UIFontTextStyleHeadline, nil),
        pill(pushReady ? @"已绑定" : @"未绑定",
             pushReady ? UIColor.systemGreenColor : UIColor.secondaryLabelColor)
      ], 8),
      note(pushReady ? (p[@"message"] ? NMBackend(p[@"message"]) : L(@"已开启异常事件推送"))
                     : L(@"绑定 Bark 后可在异常事件发生时收到 iPhone 推送")),
      nil];
  if (pushReady) {
    UIStackView *row = hstack(@[
      makeButton(@"试发通知", @"paperplane", NO, YES, nil, ^{
        [w manage:@"test" item:nil value:nil];
      }),
      makeButton(@"解绑", @"bell.slash", NO, YES, UIColor.systemRedColor, ^{
        [w confirm:@"解除 Bark 绑定"
           message:@"解绑后将停止向 iPhone 推送异常提醒。"
            action:@"解绑"
       destructive:YES
              then:^{
                [w manage:@"disable" item:nil value:nil];
              }];
      })
    ], 10);
    row.distribution = UIStackViewDistributionFillEqually;
    [pushRows addObject:row];
  } else {
    [pushRows addObject:button(@"绑定 Bark", @"bell.badge", YES, ^{
                [w prompt:@"推送设置"
                      hint:@"输入 Bark 密钥或推送地址"
                    secure:YES
                      then:^(NSString *v) {
                        [w manage:@"save" item:nil value:v];
                      }];
              })];
  }
  [self add:panel(pushRows)];

  UIStackView *pairRow = hstack(@[
    makeButton(@"重新配对", @"link", NO, YES, nil, ^{
      [w pair];
    }),
    makeButton(@"清除配对码", @"trash", NO, YES, UIColor.systemRedColor, ^{
      [w confirm:@"清除此机配对码"
         message:@"清除后需要重新粘贴配对码才能连接 R4S。"
          action:@"清除"
     destructive:YES
            then:^{
              UITabBarController *tbc = w.tabBarController;
              UINavigationController *curNav =
                  (UINavigationController *)tbc.selectedViewController;
              [Gateway.shared forget];
              for (UINavigationController *nav in tbc.viewControllers) {
                [nav popToRootViewControllerAnimated:NO];
                Monitor *m = (Monitor *)nav.viewControllers.firstObject;
                m.model = nil;
                m.answer = nil;
                m.lastArgs = nil;
                [m.chatHistory removeAllObjects];
                [m clear];
              }
              Monitor *root = (Monitor *)curNav.viewControllers.firstObject;
              [root welcome];
            }];
    })
  ], 10);
  pairRow.distribution = UIStackViewDistributionFillEqually;
  [self add:panel(@[
          label(@"网关连接", UIFontTextStyleHeadline, nil),
          pairRow
        ])];

  // Language switcher (Auto / 中文 / English)
  [self add:panel(@[
          label(@"语言 / Language", UIFontTextStyleHeadline, nil),
          [self selector:@[ @"跟随系统", @"简体中文", @"English" ]
                   index:(NSInteger)NMGetLangMode()
                  change:^(NSInteger i) {
                    NMSetLangMode((NMLangMode)i);
                    [w applyLanguage];
                  }]
        ])];
}
@end

@interface NMScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation NMScene
- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options {
  UIWindow *window =
      [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
  UITabBarController *tabs = [UITabBarController new];
  NSMutableArray *pages = [NSMutableArray array];
  NSArray *names = @[ @"总览", @"设备", @"事件", @"问答", @"安全" ],
          *titles = @[ @"总览", @"设备", @"事件", @"问答", @"安全中心" ],
          *symbols = @[
            @"waveform.path.ecg", @"desktopcomputer", @"bell",
            @"bubble.left.and.text.bubble.right", @"checkmark.shield"
          ];
  for (int i = 0; i < 5; i++) {
    Monitor *m = [Monitor new];
    m.title = L(titles[i]);
    m.page = i;
    m.isRootTab = YES;
    UINavigationController *n =
        [[UINavigationController alloc] initWithRootViewController:m];
    n.navigationBar.prefersLargeTitles = YES;
    n.tabBarItem = [[UITabBarItem alloc]
        initWithTitle:L(names[i])
                image:[UIImage systemImageNamed:symbols[i]]
                  tag:i];
    [pages addObject:n];
  }
  tabs.viewControllers = pages;
  window.rootViewController = tabs;
  window.tintColor = tint();
  self.window = window;
  [window makeKeyAndVisible];
}
@end
@interface NMApp : UIResponder <UIApplicationDelegate>
@end
@implementation NMApp
- (UISceneConfiguration *)application:(UIApplication *)app
    configurationForConnectingSceneSession:(UISceneSession *)session
                                   options:(UISceneConnectionOptions *)options {
  UISceneConfiguration *c =
      [[UISceneConfiguration alloc] initWithName:@"NetMind"
                                     sessionRole:session.role];
  c.delegateClass = NMScene.class;
  return c;
}
@end
int main(int argc, char **argv) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass(NMApp.class));
  }
}
