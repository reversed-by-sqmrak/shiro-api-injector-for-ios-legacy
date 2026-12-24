#import <UIKit/UIKit.h>

@interface SITheme : NSObject
+ (UIColor *)accentColor;
+ (UIColor *)pageColor;
+ (UIColor *)inkColor;
+ (UIColor *)mutedColor;
+ (UIColor *)cardTopColor;
+ (UIColor *)cardBottomColor;
+ (UIFont *)titleFont;
+ (UIFont *)profileFont;
+ (UIFont *)bodyFont;
+ (UIFont *)smallFont;
+ (void)styleNavigationBar:(UINavigationBar *)bar;
+ (UIImage *)rowIcon:(NSString *)name;
+ (void)drawChromeInRect:(CGRect)rect;
+ (NSString *)bytesText:(unsigned long long)bytes;
+ (NSString *)uptimeText:(unsigned long long)milliseconds;
+ (NSString *)localized:(NSString *)english;
@end
