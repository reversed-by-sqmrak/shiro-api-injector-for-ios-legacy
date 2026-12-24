#import "SITheme.h"

@implementation SITheme

+ (UIColor *)accentColor {
    return [UIColor colorWithRed:0.78f green:0.03f blue:0.38f alpha:1.0f];
}

+ (UIColor *)pageColor {
    return [UIColor colorWithRed:0.89f green:0.90f blue:0.93f alpha:1.0f];
}

+ (UIColor *)inkColor {
    return [UIColor colorWithRed:0.12f green:0.12f blue:0.14f alpha:1.0f];
}

+ (UIColor *)mutedColor {
    return [UIColor colorWithRed:0.43f green:0.43f blue:0.47f alpha:1.0f];
}

+ (UIColor *)cardTopColor {
    return [UIColor colorWithRed:0.80f green:0.30f blue:0.52f alpha:1.0f];
}

+ (UIColor *)cardBottomColor {
    return [UIColor colorWithRed:0.62f green:0.14f blue:0.38f alpha:1.0f];
}

+ (UIFont *)titleFont {
    return [UIFont boldSystemFontOfSize:21.0f];
}

+ (UIFont *)profileFont {
    return [UIFont boldSystemFontOfSize:16.0f];
}

+ (UIFont *)bodyFont {
    return [UIFont systemFontOfSize:15.0f];
}

+ (UIFont *)smallFont {
    return [UIFont systemFontOfSize:12.0f];
}

+ (UIImage *)rowIcon:(NSString *)name {
    UIImage *glyph = [UIImage imageNamed:name];
    if (!glyph) return nil;
    CGRect bounds = CGRectMake(0, 0, 28, 28);
    UIGraphicsBeginImageContextWithOptions(bounds.size, NO, 0);
    [[self accentColor] setFill];
    [[UIBezierPath bezierPathWithRoundedRect:bounds cornerRadius:6] fill];
    [glyph drawInRect:CGRectInset(bounds, 4, 4)];
    UIImage *image = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return image;
}

+ (void)drawChromeInRect:(CGRect)rect {
    CGContextRef context = UIGraphicsGetCurrentContext();
    NSArray *colors = [NSArray arrayWithObjects:(id)[self cardTopColor].CGColor,
                       (id)[self cardBottomColor].CGColor, nil];
    CGGradientRef gradient = CGGradientCreateWithColors(NULL, (CFArrayRef)colors, NULL);
    CGContextDrawLinearGradient(context, gradient, rect.origin,
                                CGPointMake(rect.origin.x, CGRectGetMaxY(rect)), 0);
    CGGradientRelease(gradient);
}

+ (void)styleNavigationBar:(UINavigationBar *)bar {
    if (!bar) return;
    bar.translucent = NO;
    CGRect bounds = CGRectMake(0, 0, 1, 44);
    UIGraphicsBeginImageContextWithOptions(bounds.size, YES, 0);
    [self drawChromeInRect:bounds];
    [[UIColor colorWithWhite:1 alpha:0.15f] setFill];
    UIRectFillUsingBlendMode(CGRectMake(0, 0, 1, 22), kCGBlendModeNormal);
    [bar setBackgroundImage:UIGraphicsGetImageFromCurrentImageContext() forBarMetrics:UIBarMetricsDefault];
    UIGraphicsEndImageContext();
    // ios 5 and 6 tint the button face, ios 7 tints the title
    bar.tintColor = [bar respondsToSelector:@selector(barTintColor)] ? [UIColor whiteColor] : [self cardBottomColor];
    NSDictionary *attributes = [NSDictionary dictionaryWithObjectsAndKeys:
                                [UIColor whiteColor], UITextAttributeTextColor,
                                [UIColor colorWithWhite:0.0f alpha:0.35f], UITextAttributeTextShadowColor,
                                [NSValue valueWithUIOffset:UIOffsetMake(0.0f, -1.0f)], UITextAttributeTextShadowOffset,
                                [UIFont boldSystemFontOfSize:17.0f], UITextAttributeFont,
                                nil];
    [bar setTitleTextAttributes:attributes];
}

+ (NSString *)bytesText:(unsigned long long)bytes {
    double value = (double)bytes;
    if (bytes < 1024ull) return [NSString stringWithFormat:@"%llu B", bytes];
    value /= 1024.0;
    if (value < 1024.0) return [NSString stringWithFormat:@"%.1f KB", value];
    value /= 1024.0;
    if (value < 1024.0) return [NSString stringWithFormat:@"%.1f MB", value];
    value /= 1024.0;
    return [NSString stringWithFormat:@"%.2f GB", value];
}

+ (NSString *)uptimeText:(unsigned long long)milliseconds {
    unsigned long long seconds = milliseconds / 1000ull;
    unsigned long long hours = seconds / 3600ull;
    unsigned long long minutes = (seconds % 3600ull) / 60ull;
    unsigned long long secs = seconds % 60ull;
    if (hours >= 24ull) return [NSString stringWithFormat:@"%llud %02lluh", hours / 24ull, hours % 24ull];
    if (hours > 0ull) return [NSString stringWithFormat:@"%lluh %02llum", hours, minutes];
    return [NSString stringWithFormat:@"%llum %02llus", minutes, secs];
}

+ (NSString *)localized:(NSString *)english {
    return english ? english : @"";
}

@end
