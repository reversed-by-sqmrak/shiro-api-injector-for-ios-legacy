#import "SIDocumentsViewController.h"
#import "SIControl.h"
#import "SITheme.h"

@interface SIDocumentsViewController () {
    NSArray *_files;
    UIActivityIndicatorView *_activity;
    UIBarButtonItem *_busyItem;
    BOOL _busy;
}
@end

@implementation SIDocumentsViewController

- (id)init {
    self = [super initWithStyle:UITableViewStyleGrouped];
    if (self) self.title = @"Documents";
    return self;
}

- (void)dealloc {
    [_files release];
    [_activity release];
    [_busyItem release];
    [super dealloc];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    [SITheme styleNavigationBar:self.navigationController.navigationBar];
    self.tableView.backgroundView = [[[UIView alloc] initWithFrame:CGRectZero] autorelease];
    self.tableView.backgroundView.backgroundColor = [SITheme pageColor];
    _activity = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleWhite];
    _activity.hidesWhenStopped = YES;
    _busyItem = [[UIBarButtonItem alloc] initWithCustomView:_activity];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reloadFiles];
}

- (void)reloadFiles {
    NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) objectAtIndex:0];
    NSArray *contents = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:documents error:NULL];
    NSMutableArray *files = [NSMutableArray array];
    NSUInteger i;
    for (i = 0; i < [contents count]; ++i) {
        NSString *name = [contents objectAtIndex:i];
        NSString *extension = [[name pathExtension] lowercaseString];
        if ([extension isEqualToString:@"conf"] || [extension isEqualToString:@"json"]) [files addObject:name];
    }
    [files sortUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
    [_files release];
    _files = [files copy];
    [self.tableView reloadData];
}

- (void)alert:(NSString *)message {
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Import" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [alert show];
    [alert release];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return [_files count] ? [_files count] : 1;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return @"FILES IN DOCUMENTS";
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    return @"Copied files become available here. Tap one to add it as a profile.";
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *identifier = @"cell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:identifier];
    if (!cell) cell = [[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:identifier] autorelease];
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleBlue;
    if (![_files count]) {
        cell.textLabel.text = @"No import files";
        cell.detailTextLabel.text = @"Copy a .conf or .json file into Documents first.";
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    {
        NSString *name = [_files objectAtIndex:indexPath.row];
        NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) objectAtIndex:0];
        NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:[documents stringByAppendingPathComponent:name] error:NULL];
        unsigned long long bytes = [[attributes objectForKey:NSFileSize] unsignedLongLongValue];
        cell.textLabel.text = name;
        cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@", [[name pathExtension] uppercaseString], [SITheme bytesText:bytes]];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    NSString *name;
    NSString *documents;
    NSString *path;
    NSData *data;
    NSString *text;
    if (![_files count] || _busy) { [tableView deselectRowAtIndexPath:indexPath animated:YES]; return; }
    name = [_files objectAtIndex:indexPath.row];
    documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) objectAtIndex:0];
    path = [documents stringByAppendingPathComponent:name];
    data = [NSData dataWithContentsOfFile:path];
    if (!data || [data length] == 0 || [data length] > 64 * 1024) {
        [tableView deselectRowAtIndexPath:indexPath animated:YES];
        [self alert:@"The file is empty or larger than 64 KiB."];
        return;
    }
    text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (!text) text = [[[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] autorelease];
    if (!text) { [tableView deselectRowAtIndexPath:indexPath animated:YES]; [self alert:@"The file is not text."]; return; }
    _busy = YES;
    [_activity startAnimating];
    self.navigationItem.rightBarButtonItem = _busyItem;
    NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:
                             @"import", @"command", text, @"text",
                             [name stringByDeletingPathExtension], @"name", nil];
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
        NSError *error = nil;
        NSDictionary *reply = [[SIControl request:request timeout:20.0 error:&error] retain];
        [reply release];
        [error retain];
        dispatch_async(dispatch_get_main_queue(), ^{
            _busy = NO;
            [_activity stopAnimating];
            self.navigationItem.rightBarButtonItem = nil;
            [tableView deselectRowAtIndexPath:indexPath animated:YES];
            if (error) {
                [self alert:[error localizedDescription]];
            } else {
                UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Profile imported" message:@"The profile is ready in the list." delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
                [alert show];
                [alert release];
                if (self.navigationController.topViewController == self) [self.navigationController popViewControllerAnimated:YES];
            }
            [error release];
        });
        [pool drain];
    });
}

@end
