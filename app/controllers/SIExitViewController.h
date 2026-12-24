#import <UIKit/UIKit.h>

@class SIExitViewController;

@protocol SIExitViewControllerDelegate <NSObject>
- (void)exitViewController:(SIExitViewController *)controller selectedLabel:(NSString *)label prefix:(NSString *)prefix;
@end

@interface SIExitViewController : UITableViewController
- (id)initWithDelegate:(id<SIExitViewControllerDelegate>)delegate exits:(NSArray *)exits currentLabel:(NSString *)label currentPrefix:(NSString *)prefix;
@end
