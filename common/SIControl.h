#import <Foundation/Foundation.h>

/* the app and the command line tool talk to the daemon through one
   length-prefixed json frame. a failed command comes back as ok=false and is
   turned into an NSError with the daemon's sentence */

@interface SIControl : NSObject
+ (NSDictionary *)request:(NSDictionary *)request timeout:(NSTimeInterval)timeout error:(NSError **)error;
@end
