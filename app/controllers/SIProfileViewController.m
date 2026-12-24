#import "SIProfileViewController.h"
#import "SIControl.h"
#import "SITheme.h"
#import "SIExitViewController.h"

@interface SIProfileViewController () <SIExitViewControllerDelegate, UIAlertViewDelegate> {
    NSDictionary *_profile;
    NSArray *_exits;
    UITextField *_nameField;
    UITextField *_mtuField;
    NSString *_exitLabel;
    NSString *_exitPrefix;
    BOOL _busy;
}
@end

@implementation SIProfileViewController

- (id)initWithProfile:(NSDictionary *)profile exits:(NSArray *)exits {
    self = [super initWithStyle:UITableViewStyleGrouped];
    if (self) {
        _profile = [profile retain];
        _exits = [exits retain];
        _exitLabel = [[profile objectForKey:@"exit"] copy];
        if (!_exitLabel) _exitLabel = [@"Direct" copy];
        _exitPrefix = [[profile objectForKey:@"nat64"] copy];
        if (!_exitPrefix) _exitPrefix = [@"" copy];
        self.title = @"Profile";
    }
    return self;
}

- (void)dealloc {
    [_profile release];
    [_exits release];
    [_nameField release];
    [_mtuField release];
    [_exitLabel release];
    [_exitPrefix release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.tableView.backgroundView = [[[UIView alloc] initWithFrame:CGRectZero] autorelease];
    self.tableView.backgroundView.backgroundColor = [SITheme pageColor];
    self.navigationItem.rightBarButtonItem = [[[UIBarButtonItem alloc] initWithTitle:@"Save" style:UIBarButtonItemStyleBordered target:self action:@selector(saveTapped:)] autorelease];
    _nameField = [[UITextField alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 210.0f, 30.0f)];
    _nameField.text = [_profile objectForKey:@"name"];
    _nameField.borderStyle = UITextBorderStyleNone;
    _nameField.autocapitalizationType = UITextAutocapitalizationTypeWords;
    _nameField.autocorrectionType = UITextAutocorrectionTypeNo;
    _nameField.clearButtonMode = UITextFieldViewModeWhileEditing;
    _nameField.returnKeyType = UIReturnKeyDone;
    _nameField.textAlignment = NSTextAlignmentRight;
    _nameField.font = [UIFont systemFontOfSize:15.0f];
    [_nameField addTarget:self action:@selector(dismissKeyboard:) forControlEvents:UIControlEventEditingDidEndOnExit];
    _mtuField = [[UITextField alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 70.0f, 30.0f)];
    _mtuField.text = [[_profile objectForKey:@"mtu"] description];
    _mtuField.borderStyle = UITextBorderStyleNone;
    _mtuField.keyboardType = UIKeyboardTypeNumberPad;
    _mtuField.textAlignment = NSTextAlignmentRight;
    _mtuField.font = [UIFont systemFontOfSize:15.0f];
    {
        UIToolbar *toolbar = [[[UIToolbar alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 320.0f, 44.0f)] autorelease];
        UIBarButtonItem *flexible = [[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:NULL] autorelease];
        UIBarButtonItem *done = [[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone target:self action:@selector(dismissKeyboard:)] autorelease];
        toolbar.items = [NSArray arrayWithObjects:flexible, done, nil];
        _mtuField.inputAccessoryView = toolbar;
    }
}

- (void)dismissKeyboard:(id)sender {
    [_nameField resignFirstResponder];
    [_mtuField resignFirstResponder];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.tableView reloadData];
}

- (void)alert:(NSString *)message {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Shiro Injector" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (NSString *)typeText {
    NSString *type = [_profile objectForKey:@"type"];
    if ([type isEqualToString:@"masque"]) return @"MASQUE";
    if ([type isEqualToString:@"amneziawg"]) return @"AmneziaWG";
    return @"WireGuard";
}

- (NSString *)endpointText {
    NSString *endpoint = [_profile objectForKey:@"endpoint"];
    NSArray *ports = [_profile objectForKey:@"ports"];
    if (![endpoint isKindOfClass:[NSString class]]) endpoint = @"";
    if ([ports isKindOfClass:[NSArray class]] && [ports count] > 1) {
        return [NSString stringWithFormat:@"%@  (%lu ports)", endpoint, (unsigned long)[ports count]];
    }
    return endpoint;
}

- (NSString *)addressText {
    NSMutableArray *parts = [NSMutableArray array];
    NSArray *ipv4 = [_profile objectForKey:@"ipv4"];
    NSArray *ipv6 = [_profile objectForKey:@"ipv6"];
    if ([ipv4 isKindOfClass:[NSArray class]] && [ipv4 count]) [parts addObjectsFromArray:ipv4];
    if ([ipv6 isKindOfClass:[NSArray class]] && [ipv6 count]) [parts addObjectsFromArray:ipv6];
    return [parts count] ? [parts componentsJoinedByString:@", "] : @"None";
}

- (NSString *)dnsText {
    NSArray *dns = [_profile objectForKey:@"dns"];
    if (![dns isKindOfClass:[NSArray class]] || ![dns count]) return @"System";
    return [dns componentsJoinedByString:@", "];
}

- (void)saveTapped:(id)sender {
    NSString *name = [_nameField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSInteger mtu = [_mtuField.text integerValue];
    if (![name length]) {
        [self alert:@"Give the profile a name."];
        return;
    }
    if (mtu < 576 || mtu > 1500 || ![[_mtuField.text stringByTrimmingCharactersInSet:[NSCharacterSet decimalDigitCharacterSet]] isEqualToString:@""]) {
        [self alert:@"The MTU must be a number from 576 to 1500."];
        return;
    }
    if (_busy) return;
    [_nameField resignFirstResponder];
    [_mtuField resignFirstResponder];
    _busy = YES;
    self.navigationItem.rightBarButtonItem.enabled = NO;
    NSMutableDictionary *request = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                                    @"update", @"command", [_profile objectForKey:@"id"], @"id",
                                    name, @"name", [NSNumber numberWithInteger:mtu], @"mtu",
                                    ([_exitLabel isEqualToString:@"Direct"] ? @"" : _exitPrefix), @"nat64", nil];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:request timeout:6.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _busy = NO;
            self.navigationItem.rightBarButtonItem.enabled = YES;
            if (error) [self alert:[error localizedDescription]];
            else [self.navigationController popViewControllerAnimated:YES];
            [error release];
        });
        [pool drain];
    });
}

- (void)selectTapped {
    if (_busy) return;
    _busy = YES;
    self.navigationItem.rightBarButtonItem.enabled = NO;
    NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:@"select", @"command", [_profile objectForKey:@"id"], @"id", nil];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:request timeout:5.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _busy = NO;
            self.navigationItem.rightBarButtonItem.enabled = YES;
            if (error) [self alert:[error localizedDescription]];
            else [self.navigationController popViewControllerAnimated:YES];
            [error release];
        });
        [pool drain];
    });
}

- (void)deleteTapped {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Delete profile" message:@"The profile and its keys will be removed from this device." delegate:self cancelButtonTitle:@"Cancel" otherButtonTitles:@"Delete", nil];
    alert.tag = 701;
    [alert show];
    [alert release];
}

- (void)alertView:(UIAlertView *)alert clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (alert.tag != 701 || buttonIndex == alert.cancelButtonIndex) return;
    if (_busy) return;
    _busy = YES;
    self.navigationItem.rightBarButtonItem.enabled = NO;
    NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:@"remove", @"command", [_profile objectForKey:@"id"], @"id", nil];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:request timeout:5.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _busy = NO;
            self.navigationItem.rightBarButtonItem.enabled = YES;
            if (error) [self alert:[error localizedDescription]];
            else [self.navigationController popViewControllerAnimated:YES];
            [error release];
        });
        [pool drain];
    });
}

- (void)exitViewController:(SIExitViewController *)controller selectedLabel:(NSString *)label prefix:(NSString *)prefix {
    [_exitLabel release];
    _exitLabel = [label copy];
    [_exitPrefix release];
    _exitPrefix = [prefix copy];
    [controller.navigationController popViewControllerAnimated:YES];
    [self.tableView reloadData];
}

#pragma mark table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 1;
    if (section == 1) return 7;
    return 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 0) return @"NAME";
    if (section == 1) return @"DETAILS";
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
        cell.detailTextLabel.text = @"Shown in the profile list.";
        cell.accessoryView = _nameField;
        return cell;
    }
    if (indexPath.section == 1) {
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        switch (indexPath.row) {
            case 0:
                cell.textLabel.text = @"Type";
                cell.detailTextLabel.text = [self typeText];
                break;
            case 1:
                cell.textLabel.text = @"Endpoint";
                cell.detailTextLabel.text = [self endpointText];
                break;
            case 2:
                cell.textLabel.text = @"Addresses";
                cell.detailTextLabel.text = [self addressText];
                break;
            case 3:
                cell.textLabel.text = @"DNS";
                cell.detailTextLabel.text = [self dnsText];
                break;
            case 4:
                cell.textLabel.text = @"MTU";
                cell.accessoryView = _mtuField;
                break;
            case 5:
                cell.textLabel.text = @"Exit route";
                cell.detailTextLabel.text = _exitLabel;
                cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
                cell.selectionStyle = UITableViewCellSelectionStyleBlue;
                break;
            default:
                if ([self.typeText isEqualToString:@"MASQUE"]) {
                    cell.textLabel.text = @"Server name";
                    cell.detailTextLabel.text = [_profile objectForKey:@"server_name"];
                } else {
                    cell.textLabel.text = @"WARP account";
                    cell.detailTextLabel.text = [[_profile objectForKey:@"warp"] boolValue] ? @"Yes" : @"No";
                }
                break;
        }
        return cell;
    }
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleBlue;
    if (indexPath.row == 0) {
        cell.textLabel.text = @"Select this profile";
        cell.detailTextLabel.text = @"Use it the next time the tunnel starts.";
    } else {
        cell.textLabel.text = @"Delete profile";
        cell.textLabel.textColor = [UIColor redColor];
        cell.detailTextLabel.text = @"Remove the keys from this device.";
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 1) {
        if (indexPath.row == 5) {
            SIExitViewController *controller = [[SIExitViewController alloc] initWithDelegate:self exits:_exits currentLabel:_exitLabel currentPrefix:_exitPrefix];
            [self.navigationController pushViewController:controller animated:YES];
            [controller release];
        }
    } else if (indexPath.section == 2) {
        if (indexPath.row == 0) [self selectTapped];
        else [self deleteTapped];
    }
}

@end
