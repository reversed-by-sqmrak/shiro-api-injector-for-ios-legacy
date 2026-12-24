#import <UIKit/UIKit.h>

@interface SIStatusHeaderView : UIView
@property (nonatomic, retain, readonly) UILabel *stateLabel;
@property (nonatomic, retain, readonly) UILabel *profileLabel;
@property (nonatomic, retain, readonly) UILabel *detailLabel;
@property (nonatomic, retain, readonly) UILabel *statsLabel;
@property (nonatomic, retain, readonly) UIButton *powerButton;
@property (nonatomic, retain, readonly) UIActivityIndicatorView *activity;
@end
