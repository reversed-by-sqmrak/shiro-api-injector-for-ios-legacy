#import "SIProfilesViewController.h"
#import "SIControl.h"
#import "SITheme.h"
#import "SIStatusHeaderView.h"
#import "SIProfileViewController.h"
#import "SIAddWarpViewController.h"
#import "SIDocumentsViewController.h"
#import "SILogsViewController.h"
#import "SIDocumentViewController.h"

@interface SIProfilesViewController () <UIActionSheetDelegate> {
    SIStatusHeaderView *_header;
    NSDictionary *_status;
    NSArray *_profiles;
    NSArray *_exits;
    NSNumber *_selected;
    NSNumber *_autoConnect;
    NSNumber *_autoReconnect;
    NSTimer *_timer;
    BOOL _refreshing;
    BOOL _offlineNotified;
    BOOL _needsReload;
    BOOL _settingsInFlight;
    BOOL _commandInFlight;
    UISwitch *_autoConnectSwitch;
    UISwitch *_autoReconnectSwitch;
    UIActivityIndicatorView *_busyIndicator;
    UIBarButtonItem *_busyItem;
}
@end

@implementation SIProfilesViewController
- (id)init {
    self = [super initWithStyle:UITableViewStyleGrouped];
    if (self) {
        self.title = @"Shiro Injector";
    }
    return self;
}

- (void)dealloc {
    [_timer invalidate];
    [_header release];
    [_status release];
    [_profiles release];
    [_exits release];
    [_selected release];
    [_autoConnect release];
    [_autoReconnect release];
    [_autoConnectSwitch release];
    [_autoReconnectSwitch release];
    [_busyIndicator release];
    [_busyItem release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.tableView.backgroundView = [[[UIView alloc] initWithFrame:CGRectZero] autorelease];
    self.tableView.backgroundView.backgroundColor = [SITheme pageColor];
    self.tableView.separatorColor = [UIColor colorWithWhite:0.82f alpha:1.0f];
    _header = [[SIStatusHeaderView alloc] initWithFrame:CGRectMake(0.0f, 0.0f, self.tableView.bounds.size.width, 150.0f)];
    _header.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    [_header.powerButton addTarget:self action:@selector(powerTapped:) forControlEvents:UIControlEventTouchUpInside];
    self.tableView.tableHeaderView = _header;
    _autoConnectSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    _autoConnectSwitch.onTintColor = [SITheme accentColor];
    [_autoConnectSwitch addTarget:self action:@selector(autoConnectChanged:) forControlEvents:UIControlEventValueChanged];
    _autoReconnectSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    _autoReconnectSwitch.onTintColor = [SITheme accentColor];
    [_autoReconnectSwitch addTarget:self action:@selector(autoReconnectChanged:) forControlEvents:UIControlEventValueChanged];
    _busyIndicator = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    _busyIndicator.hidesWhenStopped = YES;
    _busyItem = [[UIBarButtonItem alloc] initWithCustomView:_busyIndicator];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    _needsReload = YES;
    [self startTimer];
    [self refresh];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    UIView *header = self.tableView.tableHeaderView;
    if (header && fabs(header.frame.size.width - self.tableView.bounds.size.width) > 0.5f) {
        header.frame = CGRectMake(0.0f, 0.0f, self.tableView.bounds.size.width, header.frame.size.height);
        self.tableView.tableHeaderView = header;
    }
}

- (void)startTimer {
    if (_timer) return;
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(timerFired:) userInfo:nil repeats:YES];
}

- (void)timerFired:(NSTimer *)timer {
    [self refresh];
}

- (void)showBusy:(BOOL)busy {
    if (busy) {
        [_busyIndicator startAnimating];
        self.navigationItem.rightBarButtonItem = _busyItem;
    } else {
        [_busyIndicator stopAnimating];
        self.navigationItem.rightBarButtonItem = nil;
    }
}

- (void)alert:(NSString *)message {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Shiro Injector" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (NSDictionary *)selectedProfile {
    NSNumber *selected = _selected;
    NSArray *profiles = _profiles;
    NSUInteger i;
    if (!selected || ![selected isKindOfClass:[NSNumber class]]) return nil;
    for (i = 0; i < [profiles count]; ++i) {
        NSDictionary *profile = [profiles objectAtIndex:i];
        if ([[profile objectForKey:@"id"] isEqual:selected]) return profile;
    }
    return nil;
}

- (void)applyStatus:(NSDictionary *)status error:(NSError *)error {
    _refreshing = NO;
    if (!status) {
        if (!_offlineNotified && error) {
            _offlineNotified = YES;
            [self alert:[error localizedDescription]];
        }
        [_status release]; _status = nil;
        [_profiles release]; _profiles = nil;
        [_exits release]; _exits = nil;
        [_selected release]; _selected = nil;
        _header.stateLabel.text = @"DAEMON OFFLINE";
        _header.profileLabel.text = @"Shiro Injector";
        _header.detailLabel.text = @"The background daemon is not running.";
        _header.statsLabel.text = @"";
        _header.powerButton.enabled = NO;
        _header.powerButton.accessibilityLabel = @"Connect";
        [_header.powerButton setImage:[UIImage imageNamed:@"power_off"] forState:UIControlStateNormal];
        [_header.activity stopAnimating];
        if (_needsReload) { _needsReload = NO; [self.tableView reloadData]; }
        return;
    }
    _offlineNotified = NO;
    [_status release]; _status = [status retain];
    {
        NSArray *newProfiles = [status objectForKey:@"profiles"];
        NSArray *newExits = [status objectForKey:@"exits"];
        NSNumber *newSelected = [status objectForKey:@"selected"];
        NSNumber *newAutoConnect = [status objectForKey:@"auto_connect"];
        NSNumber *newAutoReconnect = [status objectForKey:@"auto_reconnect"];
        BOOL changed = _needsReload || _profiles == nil || ![newProfiles isEqualToArray:_profiles] ||
                       !(newSelected == _selected || [newSelected isEqual:_selected]);
        if (newAutoConnect && _autoConnect && ![newAutoConnect isEqual:_autoConnect]) changed = YES;
        if (newAutoReconnect && _autoReconnect && ![newAutoReconnect isEqual:_autoReconnect]) changed = YES;
        [_profiles release]; _profiles = [newProfiles retain];
        [_exits release]; _exits = [newExits retain];
        [_selected release]; _selected = [newSelected retain];
        if (newAutoConnect) { [_autoConnect release]; _autoConnect = [newAutoConnect retain]; }
        if (newAutoReconnect) { [_autoReconnect release]; _autoReconnect = [newAutoReconnect retain]; }
        if (changed) { _needsReload = NO; [self.tableView reloadData]; }
    }
    {
        NSString *state = [status objectForKey:@"state"];
        NSString *profileName = [status objectForKey:@"profile_name"];
        NSString *lastError = [status objectForKey:@"last_error"];
        NSDictionary *selected = [self selectedProfile];
        NSString *exit = [selected objectForKey:@"exit"];
        BOOL enabled = [[status objectForKey:@"enabled"] boolValue];
        BOOL connecting = [state isEqualToString:@"connecting"];
        BOOL up = [state isEqualToString:@"up"];
        if (![profileName isKindOfClass:[NSString class]] || ![profileName length]) {
            profileName = [selected objectForKey:@"name"];
        }
        if (![profileName isKindOfClass:[NSString class]] || ![profileName length]) profileName = @"No profile selected";
        if (![lastError isKindOfClass:[NSString class]]) lastError = @"";
        if (![exit isKindOfClass:[NSString class]]) exit = @"Direct";
        _header.stateLabel.text = connecting ? @"CONNECTING" : up ? @"CONNECTED" : [state isEqualToString:@"failed"] ? @"CONNECTION FAILED" : @"DISCONNECTED";
        _header.profileLabel.text = profileName;
        if (up) {
            _header.detailLabel.text = [NSString stringWithFormat:@"Exit route: %@", exit];
        } else if ([lastError length] && !connecting) {
            _header.detailLabel.text = lastError;
        } else if (connecting) {
            _header.detailLabel.text = @"Starting the tunnel and checking the peer.";
        } else {
            _header.detailLabel.text = @"Select a profile and turn the tunnel on.";
        }
        if (enabled || up) {
            unsigned long long in = [[status objectForKey:@"bytes_in"] unsignedLongLongValue];
            unsigned long long out = [[status objectForKey:@"bytes_out"] unsignedLongLongValue];
            unsigned long long uptime = [[status objectForKey:@"uptime_ms"] unsignedLongLongValue];
            _header.statsLabel.text = [NSString stringWithFormat:@"↓ %@   ↑ %@   ·   %@",
                                       [SITheme bytesText:in], [SITheme bytesText:out], [SITheme uptimeText:uptime]];
        } else {
            _header.statsLabel.text = @"";
        }
        _header.powerButton.enabled = !_commandInFlight;
        _header.powerButton.accessibilityLabel = enabled ? @"Disconnect" : @"Connect";
        [_header.powerButton setImage:[UIImage imageNamed:enabled ? @"power_on" : @"power_off"] forState:UIControlStateNormal];
        if (connecting) [_header.activity startAnimating]; else [_header.activity stopAnimating];
        if (!_settingsInFlight) {
            if (_autoConnect && [_autoConnect isKindOfClass:[NSNumber class]]) _autoConnectSwitch.on = [_autoConnect boolValue];
            if (_autoReconnect && [_autoReconnect isKindOfClass:[NSNumber class]]) _autoReconnectSwitch.on = [_autoReconnect boolValue];
        }
    }
}

- (void)refresh {
    if (_refreshing) return;
    _refreshing = YES;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *status = [[SIControl request:[NSDictionary dictionaryWithObject:@"status" forKey:@"command"]
                                          timeout:4.0 error:&error] retain];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self applyStatus:status error:error];
            [status release];
            [error release];
        });
        [pool drain];
    });
}

- (void)powerTapped:(UIButton *)button {
    if (_commandInFlight) return;
    BOOL enabled = [[_status objectForKey:@"enabled"] boolValue];
    _commandInFlight = YES;
    button.enabled = NO;
    [self showBusy:YES];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSString *command = enabled ? @"disconnect" : @"connect";
        NSDictionary *reply = [[SIControl request:[NSDictionary dictionaryWithObject:command forKey:@"command"]
                                          timeout:8.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _commandInFlight = NO;
            [self showBusy:NO];
            if (error) [self alert:[error localizedDescription]];
            [self refresh];
            [error release];
        });
        [pool drain];
    });
}

- (void)autoConnectChanged:(UISwitch *)toggle {
    [self settingsChangedWithAutoConnect:toggle.on autoReconnect:_autoReconnectSwitch.on revert:toggle];
}

- (void)autoReconnectChanged:(UISwitch *)toggle {
    [self settingsChangedWithAutoConnect:_autoConnectSwitch.on autoReconnect:toggle.on revert:toggle];
}

- (void)settingsChangedWithAutoConnect:(BOOL)autoConnect autoReconnect:(BOOL)autoReconnect revert:(UISwitch *)toggle {
    if (_settingsInFlight) return;
    _settingsInFlight = YES;
    _autoConnectSwitch.enabled = NO;
    _autoReconnectSwitch.enabled = NO;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:
                                 @"settings", @"command",
                                 [NSNumber numberWithBool:autoConnect], @"auto_connect",
                                 [NSNumber numberWithBool:autoReconnect], @"auto_reconnect", nil];
        NSDictionary *reply = [[SIControl request:request timeout:5.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _settingsInFlight = NO;
            _autoConnectSwitch.enabled = YES;
            _autoReconnectSwitch.enabled = YES;
            if (error) {
                [self alert:[error localizedDescription]];
                _autoConnectSwitch.on = [_autoConnect boolValue];
                _autoReconnectSwitch.on = [_autoReconnect boolValue];
            }
            [self refresh];
            [error release];
        });
        [pool drain];
    });
}

- (void)openActionSheet {
    UIActionSheet *sheet = [[UIActionSheet alloc] initWithTitle:@"Add a profile" delegate:self
                                             cancelButtonTitle:@"Cancel" destructiveButtonTitle:nil
                                             otherButtonTitles:@"Add WARP (MASQUE)", @"Add WARP (WireGuard)", @"Import from clipboard", @"Import from Documents", nil];
    [sheet showFromRect:[self.tableView rectForRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:1]]
                 inView:self.view animated:YES];
    [sheet release];
}

- (void)actionSheet:(UIActionSheet *)sheet clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == sheet.cancelButtonIndex) return;
    if (buttonIndex == 0) {
        SIAddWarpViewController *controller = [[SIAddWarpViewController alloc] initWithMode:@"masque"];
        [self.navigationController pushViewController:controller animated:YES];
        [controller release];
    } else if (buttonIndex == 1) {
        SIAddWarpViewController *controller = [[SIAddWarpViewController alloc] initWithMode:@"wireguard"];
        [self.navigationController pushViewController:controller animated:YES];
        [controller release];
    } else if (buttonIndex == 2) {
        [self importClipboard];
    } else if (buttonIndex == 3) {
        SIDocumentsViewController *controller = [[SIDocumentsViewController alloc] init];
        [self.navigationController pushViewController:controller animated:YES];
        [controller release];
    }
}

- (void)importText:(NSString *)text name:(NSString *)name {
    if (!text || ![text length]) return;
    [self showBusy:YES];
    NSString *copy = [text copy];
    NSString *profileName = [name copy];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSMutableDictionary *request = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                                       @"import", @"command", copy, @"text", nil];
        if (profileName && [profileName length]) [request setObject:profileName forKey:@"name"];
        NSDictionary *reply = [[SIControl request:request timeout:20.0 error:&error] retain];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self showBusy:NO];
            if (error) [self alert:[error localizedDescription]];
            else {
                UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Profile imported" message:@"The profile is ready in the list." delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
                [alert show];
                [alert release];
            }
            [self refresh];
            [reply release];
            [error release];
            [copy release];
            [profileName release];
        });
        [pool drain];
    });
}

- (void)importClipboard {
    NSString *text = [[UIPasteboard generalPasteboard] string];
    if (![text length]) {
        [self alert:@"The clipboard is empty."];
        return;
    }
    [self importText:text name:nil];
}

#pragma mark table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 4;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return [_profiles count] ? [_profiles count] : 1;
    if (section == 1) return 1;
    if (section == 2) return 3;
    return 2;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == 0) return @"PROFILES";
    if (section == 2) return @"PREFERENCES";
    if (section == 3) return @"ABOUT";
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 3) return @"Shiro Injector 1.0.0-stable · GNU GPL v3";
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *profile_id = @"profile";
    static NSString *plain_id = @"plain";
    UITableViewCell *cell;
    if (indexPath.section == 0) {
        cell = [tableView dequeueReusableCellWithIdentifier:profile_id];
        if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:profile_id] autorelease];
        cell.accessoryView = nil;
        if (![_profiles count]) {
            cell.textLabel.text = @"No profiles yet";
            cell.detailTextLabel.text = @"Add a WARP device or import a WireGuard configuration.";
            cell.imageView.image = nil;
            cell.accessoryType = UITableViewCellAccessoryNone;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
            return cell;
        }
        {
            NSDictionary *profile = [_profiles objectAtIndex:indexPath.row];
            NSNumber *identifier = [profile objectForKey:@"id"];
            NSString *type = [profile objectForKey:@"type"];
            NSString *endpoint = [profile objectForKey:@"endpoint"];
            NSString *exit = [profile objectForKey:@"exit"];
            NSMutableArray *parts = [NSMutableArray array];
            if ([type isKindOfClass:[NSString class]]) [parts addObject:[type uppercaseString]];
            if ([endpoint isKindOfClass:[NSString class]]) [parts addObject:endpoint];
            if ([exit isKindOfClass:[NSString class]] && ![exit isEqualToString:@"Direct"]) [parts addObject:exit];
            cell.textLabel.text = [profile objectForKey:@"name"];
            cell.detailTextLabel.text = [parts componentsJoinedByString:@"  ·  "];
            cell.textLabel.textColor = [SITheme inkColor];
            cell.detailTextLabel.textColor = [SITheme mutedColor];
            cell.imageView.image = ([identifier isEqual:_selected]) ? [UIImage imageNamed:@"check"] : nil;
            cell.accessoryType = UITableViewCellAccessoryDetailDisclosureButton;
            cell.selectionStyle = UITableViewCellSelectionStyleBlue;
        }
        return cell;
    }
    if (indexPath.section == 1) {
        cell = [tableView dequeueReusableCellWithIdentifier:plain_id];
        if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:plain_id] autorelease];
        cell.imageView.image = [SITheme rowIcon:@"glyph-cloud"];
        cell.textLabel.text = @"Add profile";
        cell.detailTextLabel.text = @"WARP, .conf or .json";
        cell.accessoryView = nil;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleBlue;
        return cell;
    }
    if (indexPath.section == 2) {
        cell = [tableView dequeueReusableCellWithIdentifier:plain_id];
        if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:plain_id] autorelease];
        cell.accessoryType = UITableViewCellAccessoryNone;
        cell.accessoryView = nil;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        if (indexPath.row == 0) {
            cell.imageView.image = [SITheme rowIcon:@"glyph-bolt"];
            cell.textLabel.text = @"Auto connect";
            cell.detailTextLabel.text = @"Connect at startup";
            cell.accessoryView = _autoConnectSwitch;
            cell.selectionStyle = UITableViewCellSelectionStyleNone;
        } else if (indexPath.row == 1) {
            cell.imageView.image = [SITheme rowIcon:@"glyph-reconnect"];
            cell.textLabel.text = @"Auto reconnect";
            cell.detailTextLabel.text = @"Retry on disconnect";
            cell.accessoryView = _autoReconnectSwitch;
        } else {
            cell.imageView.image = [SITheme rowIcon:@"glyph-logs"];
            cell.textLabel.text = @"Logs";
            cell.detailTextLabel.text = @"Daemon activity and connection errors.";
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleBlue;
        }
        return cell;
    }
    cell = [tableView dequeueReusableCellWithIdentifier:plain_id];
    if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:plain_id] autorelease];
    cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    cell.accessoryView = nil;
    cell.selectionStyle = UITableViewCellSelectionStyleBlue;
    if (indexPath.row == 0) {
        cell.imageView.image = [SITheme rowIcon:@"glyph-code"];
        cell.textLabel.text = @"License";
        cell.detailTextLabel.text = @"GNU General Public License v3";
    } else {
        cell.imageView.image = [SITheme rowIcon:@"glyph-info"];
        cell.textLabel.text = @"Notices";
        cell.detailTextLabel.text = @"Third-party software and data";
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 0) {
        if (![_profiles count]) return;
        NSDictionary *profile = [_profiles objectAtIndex:indexPath.row];
        if ([[_status objectForKey:@"enabled"] boolValue]) {
            [self alert:@"Disconnect before selecting another profile."];
            return;
        }
        NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:@"select", @"command", [profile objectForKey:@"id"], @"id", nil];
        [self showBusy:YES];
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
            NSError *error = nil;
            NSDictionary *reply = [[SIControl request:request timeout:5.0 error:&error] retain];
            [reply release];
            [error retain];
            dispatch_async(dispatch_get_main_queue(), ^{
                [self showBusy:NO];
                if (error) [self alert:[error localizedDescription]];
                [self refresh];
                [error release];
            });
            [pool drain];
        });
    } else if (indexPath.section == 1) {
        [self openActionSheet];
    } else if (indexPath.section == 2 && indexPath.row == 2) {
        SILogsViewController *controller = [[SILogsViewController alloc] init];
        [self.navigationController pushViewController:controller animated:YES];
        [controller release];
    } else if (indexPath.section == 3) {
        SIDocumentViewController *controller = [[SIDocumentViewController alloc] initWithTitle:(indexPath.row == 0 ? @"License" : @"Notices")
                                                                                       resource:(indexPath.row == 0 ? @"LICENSE" : @"THIRD_PARTY_NOTICES.md")];
        [self.navigationController pushViewController:controller animated:YES];
        [controller release];
    }
}

- (void)tableView:(UITableView *)tableView accessoryButtonTappedForRowWithIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section != 0 || ![_profiles count]) return;
    NSDictionary *profile = [_profiles objectAtIndex:indexPath.row];
    SIProfileViewController *controller = [[SIProfileViewController alloc] initWithProfile:profile exits:_exits];
    [self.navigationController pushViewController:controller animated:YES];
    [controller release];
}

@end
