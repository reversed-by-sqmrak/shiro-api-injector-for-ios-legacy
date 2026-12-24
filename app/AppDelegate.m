#import "AppDelegate.h"
#import "SITheme.h"
#import "SIProfilesViewController.h"

@implementation SIAppDelegate

@synthesize window = _window;

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    SIProfilesViewController *profiles = [[SIProfilesViewController alloc] init];
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:profiles];
    [profiles release];
    [SITheme styleNavigationBar:navigation.navigationBar];
    self.window = [[[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]] autorelease];
    self.window.backgroundColor = [SITheme pageColor];
    self.window.rootViewController = navigation;
    [navigation release];
    [self.window makeKeyAndVisible];
    return YES;
}

- (void)dealloc {
    [_window release];
    [super dealloc];
}

@end
