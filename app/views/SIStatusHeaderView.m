#import "SIStatusHeaderView.h"
#import "SITheme.h"

@implementation SIStatusHeaderView

- (id)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        self.opaque = NO;
        self.contentMode = UIViewContentModeRedraw;
        _stateLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _stateLabel.backgroundColor = [UIColor clearColor];
        _stateLabel.textColor = [UIColor colorWithWhite:1.0f alpha:0.72f];
        _stateLabel.font = [UIFont boldSystemFontOfSize:11.0f];
        [self addSubview:_stateLabel];
        _profileLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _profileLabel.backgroundColor = [UIColor clearColor];
        _profileLabel.textColor = [UIColor whiteColor];
        _profileLabel.font = [UIFont boldSystemFontOfSize:19.0f];
        _profileLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [self addSubview:_profileLabel];
        _detailLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _detailLabel.backgroundColor = [UIColor clearColor];
        _detailLabel.textColor = [UIColor colorWithWhite:1.0f alpha:0.78f];
        _detailLabel.font = [UIFont systemFontOfSize:12.0f];
        _detailLabel.numberOfLines = 2;
        [self addSubview:_detailLabel];
        _statsLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        _statsLabel.backgroundColor = [UIColor clearColor];
        _statsLabel.textColor = [UIColor colorWithWhite:1.0f alpha:0.65f];
        _statsLabel.font = [UIFont systemFontOfSize:11.0f];
        [self addSubview:_statsLabel];
        _powerButton = [[UIButton buttonWithType:UIButtonTypeCustom] retain];
        _powerButton.enabled = NO;
        [_powerButton setImage:[UIImage imageNamed:@"power_off"] forState:UIControlStateNormal];
        _powerButton.adjustsImageWhenHighlighted = YES;
        _powerButton.accessibilityLabel = @"Connect or disconnect";
        [self addSubview:_powerButton];
        _activity = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
        _activity.hidesWhenStopped = YES;
        [self addSubview:_activity];
    }
    return self;
}

- (void)dealloc {
    [_stateLabel release];
    [_profileLabel release];
    [_detailLabel release];
    [_statsLabel release];
    [_powerButton release];
    [_activity release];
    [super dealloc];
}

- (void)drawRect:(CGRect)rect {
    CGRect card = CGRectInset(self.bounds, 12.0f, 8.0f);
    UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:card cornerRadius:10.0f];
    CGContextRef context = UIGraphicsGetCurrentContext();
    CGContextSaveGState(context);
    [path addClip];
    [SITheme drawChromeInRect:card];
    CGContextRestoreGState(context);
    [[UIColor colorWithWhite:1.0f alpha:0.12f] setStroke];
    path.lineWidth = 1.0f;
    [path stroke];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect card = CGRectInset(self.bounds, 12.0f, 8.0f);
    CGFloat button = 68.0f;
    CGFloat left = CGRectGetMinX(card) + 16.0f;
    CGFloat right = CGRectGetMaxX(card) - 16.0f;
    CGFloat text_width = right - left - (button + 8.0f);
    self.stateLabel.frame = CGRectMake(left, CGRectGetMinY(card) + 14.0f, 130.0f, 16.0f);
    self.activity.center = CGPointMake(left + 132.0f, CGRectGetMinY(card) + 22.0f);
    self.profileLabel.frame = CGRectMake(left, CGRectGetMinY(card) + 32.0f, text_width, 26.0f);
    self.detailLabel.frame = CGRectMake(left, CGRectGetMinY(card) + 61.0f, text_width, 34.0f);
    self.statsLabel.frame = CGRectMake(left, CGRectGetMaxY(card) - 30.0f, right - left, 18.0f);
    self.powerButton.frame = CGRectMake(CGRectGetMaxX(card) - button - 16.0f,
                                        CGRectGetMinY(card) + 18.0f, button, button);
}

@end
