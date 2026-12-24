#import "SIAddWarpViewController.h"
#import "SIControl.h"
#import "SITheme.h"

@interface SIAddWarpViewController () {
    NSString *_mode;
    UITextField *_nameField;
    UISegmentedControl *_modeControl;
    UIBarButtonItem *_registerItem;
    UIActivityIndicatorView *_activity;
    UIBarButtonItem *_busyItem;
    BOOL _busy;
}
@end

@implementation SIAddWarpViewController

- (id)initWithMode:(NSString *)mode {
    self = [super initWithStyle:UITableViewStyleGrouped];
    if (self) {
        _mode = [mode copy];
        self.title = @"Add WARP";
    }
    return self;
}

- (void)dealloc {
    [_mode release];
    [_nameField release];
    [_modeControl release];
    [_registerItem release];
    [_activity release];
    [_busyItem release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.tableView.backgroundView = [[[UIView alloc] initWithFrame:CGRectZero] autorelease];
    self.tableView.backgroundView.backgroundColor = [SITheme pageColor];
    _nameField = [[UITextField alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 200.0f, 30.0f)];
    _nameField.placeholder = @"WARP";
    _nameField.borderStyle = UITextBorderStyleNone;
    _nameField.autocapitalizationType = UITextAutocapitalizationTypeWords;
    _nameField.autocorrectionType = UITextAutocorrectionTypeNo;
    _nameField.clearButtonMode = UITextFieldViewModeWhileEditing;
    _nameField.returnKeyType = UIReturnKeyDone;
    _nameField.textAlignment = NSTextAlignmentRight;
    _nameField.font = [UIFont systemFontOfSize:15.0f];
    [_nameField addTarget:self action:@selector(dismissKeyboard:) forControlEvents:UIControlEventEditingDidEndOnExit];
    _modeControl = [[UISegmentedControl alloc] initWithItems:[NSArray arrayWithObjects:@"MASQUE", @"WireGuard", nil]];
    _modeControl.frame = CGRectMake(0.0f, 0.0f, 180.0f, 30.0f);
    _modeControl.selectedSegmentIndex = [_mode isEqualToString:@"wireguard"] ? 1 : 0;
    [_modeControl addTarget:self action:@selector(modeChanged:) forControlEvents:UIControlEventValueChanged];
    _registerItem = [[UIBarButtonItem alloc] initWithTitle:@"Register" style:UIBarButtonItemStyleBordered target:self action:@selector(registerTapped:)];
    _activity = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    _activity.hidesWhenStopped = YES;
    _busyItem = [[UIBarButtonItem alloc] initWithCustomView:_activity];
    self.navigationItem.rightBarButtonItem = _registerItem;
}

- (void)dismissKeyboard:(id)sender {
    [_nameField resignFirstResponder];
}

- (void)modeChanged:(UISegmentedControl *)control {
    [_mode release];
    _mode = [control.selectedSegmentIndex == 1 ? @"wireguard" : @"masque" copy];
}

- (void)alert:(NSString *)message {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"WARP registration" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (void)registerTapped:(id)sender {
    if (_busy) return;
    [_nameField resignFirstResponder];
    _busy = YES;
    self.navigationItem.rightBarButtonItem = _busyItem;
    [_activity startAnimating];
    NSMutableDictionary *request = [NSMutableDictionary dictionaryWithObjectsAndKeys:@"register", @"command", _mode, @"mode", nil];
    if ([_nameField.text length]) [request setObject:_nameField.text forKey:@"name"];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:request timeout:70.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _busy = NO;
            [_activity stopAnimating];
            self.navigationItem.rightBarButtonItem = _registerItem;
            if (error) [self alert:[error localizedDescription]];
            else if (self.navigationController && self.navigationController.topViewController == self)
                [self.navigationController popViewControllerAnimated:YES];
            [error release];
        });
        [pool drain];
    });
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 1;
    if (section == 1) return 2;
    return 0;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 0) return @"PROFILE";
    if (section == 1) return @"PROTOCOL";
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 1) return @"MASQUE runs over TLS on TCP 443 and works where UDP is blocked. WireGuard is the lighter UDP path. Both register one device with Cloudflare.";
    if (section == 2) return @"The account keys are generated on this device and kept in the root-owned profile store. They are never shown here.";
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *identifier = @"cell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:identifier];
    if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:identifier] autorelease];
    cell.accessoryView = nil;
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    if (indexPath.section == 0) {
        cell.textLabel.text = @"Name";
        cell.detailTextLabel.text = @"Optional label for this device.";
        cell.accessoryView = _nameField;
    } else if (indexPath.section == 1) {
        if (indexPath.row == 0) {
            cell.textLabel.text = @"Mode";
            cell.detailTextLabel.text = @"Change it before registering.";
            cell.accessoryView = _modeControl;
        } else {
            cell.textLabel.text = @"Account";
            cell.detailTextLabel.text = @"A new Cloudflare WARP device";
        }
    }
    return cell;
}

@end
