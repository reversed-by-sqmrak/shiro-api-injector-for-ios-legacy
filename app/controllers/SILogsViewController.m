#import "SILogsViewController.h"
#import "SIControl.h"
#import "SITheme.h"

@interface SILogsViewController () {
    UITextView *_textView;
    UIBarButtonItem *_refreshItem;
    UIActivityIndicatorView *_activity;
    UIBarButtonItem *_busyItem;
    BOOL _loading;
}
@end

@implementation SILogsViewController

- (void)dealloc {
    [_textView release];
    [_refreshItem release];
    [_activity release];
    [_busyItem release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Logs";
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.view.backgroundColor = [SITheme pageColor];
    _textView = [[UITextView alloc] initWithFrame:self.view.bounds];
    _textView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _textView.font = [UIFont fontWithName:@"Courier" size:11.0f];
    if (!_textView.font) _textView.font = [UIFont systemFontOfSize:11.0f];
    _textView.textColor = [SITheme inkColor];
    _textView.backgroundColor = [UIColor whiteColor];
    _textView.editable = NO;
    _textView.alwaysBounceVertical = YES;
    [self.view addSubview:_textView];
    _refreshItem = [[UIBarButtonItem alloc] initWithTitle:@"Refresh" style:UIBarButtonItemStyleBordered target:self action:@selector(reloadLogs)];
    _activity = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    _activity.hidesWhenStopped = YES;
    _busyItem = [[UIBarButtonItem alloc] initWithCustomView:_activity];
    self.navigationItem.rightBarButtonItem = _refreshItem;
    UIBarButtonItem *copyItem = [[[UIBarButtonItem alloc] initWithTitle:@"Copy" style:UIBarButtonItemStyleBordered target:self action:@selector(copyLogs)] autorelease];
    UIBarButtonItem *space = [[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:NULL] autorelease];
    UIBarButtonItem *clearItem = [[[UIBarButtonItem alloc] initWithTitle:@"Clear" style:UIBarButtonItemStyleBordered target:self action:@selector(clearTapped)] autorelease];
    self.toolbarItems = [NSArray arrayWithObjects:copyItem, space, clearItem, nil];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    self.navigationController.toolbarHidden = NO;
    self.navigationController.toolbar.barStyle = UIBarStyleBlack;
    self.navigationController.toolbar.translucent = NO;
    [self reloadLogs];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    self.navigationController.toolbarHidden = YES;
}

- (void)alert:(NSString *)message {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Logs" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (void)reloadLogs {
    if (_loading) return;
    _loading = YES;
    [_activity startAnimating];
    self.navigationItem.rightBarButtonItem = _busyItem;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:[NSDictionary dictionaryWithObject:@"logs" forKey:@"command"]
                                          timeout:5.0 error:&error] retain];
        NSString *logs = [[reply objectForKey:@"logs"] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _loading = NO;
            [_activity stopAnimating];
            self.navigationItem.rightBarButtonItem = _refreshItem;
            if (error) [self alert:[error localizedDescription]];
            else {
                [_textView setText:logs ? logs : @""];
                if ([_textView.text length] > 0) [_textView scrollRangeToVisible:NSMakeRange([_textView.text length] - 1, 1)];
            }
            [logs release];
            [error release];
        });
        [pool drain];
    });
}

- (void)copyLogs {
    [[UIPasteboard generalPasteboard] setString:_textView.text];
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Logs" message:@"The log was copied." delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (void)clearTapped {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Clear logs" message:@"Remove the daemon log from this device?" delegate:self cancelButtonTitle:@"Cancel" otherButtonTitles:@"Clear", nil];
    alert.tag = 801;
    [alert show];
    [alert release];
}

- (void)alertView:(UIAlertView *)alert clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (alert.tag != 801 || buttonIndex == alert.cancelButtonIndex) return;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:[NSDictionary dictionaryWithObject:@"clearLogs" forKey:@"command"]
                                          timeout:5.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) [self alert:[error localizedDescription]];
            else [self reloadLogs];
            [error release];
        });
        [pool drain];
    });
}

@end
