#import "SIExitViewController.h"
#import "SITheme.h"

@interface SIExitViewController () {
    id<SIExitViewControllerDelegate> _delegate;
    NSArray *_exits;
    NSString *_currentLabel;
    NSString *_currentPrefix;
    UITextField *_customField;
}
@end

@implementation SIExitViewController

- (id)initWithDelegate:(id<SIExitViewControllerDelegate>)delegate exits:(NSArray *)exits currentLabel:(NSString *)label currentPrefix:(NSString *)prefix {
    self = [super initWithStyle:UITableViewStyleGrouped];
    if (self) {
        _delegate = delegate;
        _exits = [exits retain];
        _currentLabel = [label copy];
        if (!_currentLabel) _currentLabel = [@"Direct" copy];
        _currentPrefix = [prefix copy];
        if (!_currentPrefix) _currentPrefix = [@"" copy];
        self.title = @"Exit route";
    }
    return self;
}

- (void)dealloc {
    [_exits release];
    [_currentLabel release];
    [_currentPrefix release];
    [_customField release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.tableView.backgroundView = [[[UIView alloc] initWithFrame:CGRectZero] autorelease];
    self.tableView.backgroundView.backgroundColor = [SITheme pageColor];
    _customField = [[UITextField alloc] initWithFrame:CGRectMake(0.0f, 0.0f, 250.0f, 30.0f)];
    _customField.borderStyle = UITextBorderStyleNone;
    _customField.placeholder = @"2a00:1098:2b::/96";
    _customField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _customField.autocorrectionType = UITextAutocorrectionTypeNo;
    _customField.keyboardType = UIKeyboardTypeASCIICapable;
    _customField.clearButtonMode = UITextFieldViewModeWhileEditing;
    _customField.font = [UIFont systemFontOfSize:14.0f];
    if ([_currentLabel isEqualToString:@"Custom"]) _customField.text = _currentPrefix;
}

- (void)useCustom {
    NSString *prefix = [_customField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (![prefix length]) {
        UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Exit route" message:@"Enter a NAT64 prefix in the form address/96." delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
        [alert show];
        [alert release];
        return;
    }
    [_customField resignFirstResponder];
    if (_delegate) [_delegate exitViewController:self selectedLabel:@"Custom" prefix:prefix];
}

- (void)selectExit:(NSDictionary *)exit {
    if (_delegate) {
        [_delegate exitViewController:self selectedLabel:[exit objectForKey:@"label"] prefix:[exit objectForKey:@"prefix"]];
    }
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 3;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 1;
    if (section == 1) return [_exits count];
    return 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 0) return @"DIRECT";
    if (section == 1) return @"PUBLIC NAT64 EXITS";
    return @"CUSTOM /96 PREFIX";
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 2) return @"The server is dialed through this prefix, so WARP sees the country of the translator. Your device needs working IPv6 for this.";
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *identifier = @"cell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:identifier];
    if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:identifier] autorelease];
    cell.accessoryView = nil;
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleBlue;
    if (indexPath.section == 0) {
        cell.textLabel.text = @"Direct";
        cell.detailTextLabel.text = @"Use the network's own route to the server.";
        if ([_currentLabel isEqualToString:@"Direct"]) cell.accessoryType = UITableViewCellAccessoryCheckmark;
    } else if (indexPath.section == 1) {
        NSDictionary *exit = [_exits objectAtIndex:indexPath.row];
        cell.textLabel.text = [exit objectForKey:@"label"];
        cell.detailTextLabel.text = [exit objectForKey:@"prefix"];
        if ([[exit objectForKey:@"label"] isEqualToString:_currentLabel]) cell.accessoryType = UITableViewCellAccessoryCheckmark;
    } else if (indexPath.row == 0) {
        cell.textLabel.text = @"Prefix";
        cell.accessoryView = _customField;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    } else {
        cell.textLabel.text = @"Use custom prefix";
        cell.selectionStyle = UITableViewCellSelectionStyleBlue;
        if ([_currentLabel isEqualToString:@"Custom"]) cell.accessoryType = UITableViewCellAccessoryCheckmark;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 0) {
        if (_delegate) [_delegate exitViewController:self selectedLabel:@"Direct" prefix:@""];
    } else if (indexPath.section == 1) {
        [self selectExit:[_exits objectAtIndex:indexPath.row]];
    } else if (indexPath.row == 1) {
        [self useCustom];
    }
}

@end
