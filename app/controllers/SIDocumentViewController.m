#import "SIDocumentViewController.h"
#import "SITheme.h"

@interface SIDocumentViewController () {
    NSString *_documentTitle;
    NSString *_resource;
    UITextView *_textView;
}
@end

@implementation SIDocumentViewController

- (id)initWithTitle:(NSString *)title resource:(NSString *)resource {
    self = [super init];
    if (self) {
        _documentTitle = [title copy];
        _resource = [resource copy];
    }
    return self;
}

- (void)dealloc {
    [_documentTitle release];
    [_resource release];
    [_textView release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = _documentTitle;
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.view.backgroundColor = [SITheme pageColor];
    _textView = [[UITextView alloc] initWithFrame:self.view.bounds];
    _textView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _textView.editable = NO;
    _textView.backgroundColor = [UIColor whiteColor];
    _textView.textColor = [SITheme inkColor];
    _textView.font = [UIFont systemFontOfSize:13.0f];
    _textView.text = @"The document is not in this build.";
    if (_resource) {
        NSString *path = [[NSBundle mainBundle] pathForResource:_resource ofType:nil];
        if (path) {
            NSString *text = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
            if (text) _textView.text = text;
        }
    }
    [self.view addSubview:_textView];
}

@end
