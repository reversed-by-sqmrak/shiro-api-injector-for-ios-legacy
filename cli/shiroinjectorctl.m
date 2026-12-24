#import <Foundation/Foundation.h>
#import "SIControl.h"

static void usage(void) {
    fprintf(stderr,
            "usage: shiroinjectorctl <command> [arguments]\n"
            "  status\n"
            "  profiles\n"
            "  connect | disconnect | retry\n"
            "  select <profile-id>\n"
            "  remove <profile-id>\n"
            "  import <file>\n"
            "  register <masque|wireguard> [name]\n"
            "  logs\n"
            "  clear-logs\n"
            "  ping\n");
}

static int run(NSDictionary *request, NSTimeInterval timeout, NSDictionary **reply) {
    NSError *error = nil;
    NSDictionary *result = [SIControl request:request timeout:timeout error:&error];
    if (!result) {
        fprintf(stderr, "%s\n", [[error localizedDescription] UTF8String]);
        return 1;
    }
    if (reply) *reply = result;
    return 0;
}

int main(int argc, char **argv) {
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    int result = 1;
    if (argc < 2) { usage(); [pool drain]; return 1; }
    {
        NSString *command = [NSString stringWithUTF8String:argv[1]];
        if ([command isEqualToString:@"status"]) {
            NSDictionary *reply = nil;
            if (run([NSDictionary dictionaryWithObject:@"status" forKey:@"command"], 5.0, &reply)) goto done;
            printf("state: %s\n", [[reply objectForKey:@"state"] UTF8String]);
            printf("enabled: %s\n", [[reply objectForKey:@"enabled"] boolValue] ? "yes" : "no");
            printf("selected: %s\n", [[[reply objectForKey:@"selected"] description] UTF8String]);
            printf("profile: %s\n", [[[reply objectForKey:@"profile_name"] description] UTF8String]);
            printf("bytes in: %llu, out: %llu\n",
                   [[reply objectForKey:@"bytes_in"] unsignedLongLongValue],
                   [[reply objectForKey:@"bytes_out"] unsignedLongLongValue]);
            printf("handshakes: %llu\n", [[reply objectForKey:@"handshakes"] unsignedLongLongValue]);
            if ([[reply objectForKey:@"last_error"] length]) printf("error: %s\n", [[reply objectForKey:@"last_error"] UTF8String]);
            result = 0;
        } else if ([command isEqualToString:@"profiles"]) {
            NSDictionary *reply = nil;
            NSUInteger i;
            if (run([NSDictionary dictionaryWithObject:@"profiles" forKey:@"command"], 5.0, &reply)) goto done;
            printf("selected: %s\n", [[[reply objectForKey:@"selected"] description] UTF8String]);
            for (i = 0; i < [[reply objectForKey:@"profiles"] count]; ++i) {
                NSDictionary *profile = [[reply objectForKey:@"profiles"] objectAtIndex:i];
                printf("%s  %s  %s  %s\n",
                       [[[profile objectForKey:@"id"] description] UTF8String],
                       [[profile objectForKey:@"type"] UTF8String],
                       [[profile objectForKey:@"name"] UTF8String],
                       [[[profile objectForKey:@"endpoint"] description] UTF8String]);
            }
            result = 0;
        } else if ([command isEqualToString:@"connect"] || [command isEqualToString:@"disconnect"] || [command isEqualToString:@"retry"] || [command isEqualToString:@"clear-logs"]) {
            if (run([NSDictionary dictionaryWithObject:command forKey:@"command"], 8.0, NULL)) goto done;
            result = 0;
        } else if ([command isEqualToString:@"select"] || [command isEqualToString:@"remove"]) {
            NSDictionary *reply = nil;
            if (argc != 3) { usage(); goto done; }
            if (run([NSDictionary dictionaryWithObjectsAndKeys:command, @"command",
                     [NSNumber numberWithInteger:[[NSString stringWithUTF8String:argv[2]] integerValue]], @"id", nil], 8.0, &reply)) goto done;
            result = 0;
        } else if ([command isEqualToString:@"import"]) {
            NSDictionary *reply = nil;
            if (argc != 3) { usage(); goto done; }
            {
                NSString *path = [NSString stringWithUTF8String:argv[2]];
                NSData *data = [NSData dataWithContentsOfFile:path];
                NSString *text;
                if (!data) { fprintf(stderr, "cannot read %s\n", argv[2]); goto done; }
                text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
                if (!text) text = [[[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] autorelease];
                if (!text) { fprintf(stderr, "the file is not text\n"); goto done; }
                if (run([NSDictionary dictionaryWithObjectsAndKeys:@"import", @"command",
                         text, @"text", [[path lastPathComponent] stringByDeletingPathExtension], @"name", nil], 25.0, &reply)) goto done;
                printf("profile %s imported\n", [[[reply objectForKey:@"profile_id"] description] UTF8String]);
            }
            result = 0;
        } else if ([command isEqualToString:@"register"]) {
            NSDictionary *reply = nil;
            NSMutableDictionary *request;
            if (argc < 3) { usage(); goto done; }
            request = [NSMutableDictionary dictionaryWithObjectsAndKeys:@"register", @"command",
                       [NSString stringWithUTF8String:argv[2]], @"mode", nil];
            if (argc > 3) [request setObject:[NSString stringWithUTF8String:argv[3]] forKey:@"name"];
            if (run(request, 75.0, &reply)) goto done;
            printf("profile %s registered\n", [[[reply objectForKey:@"profile_id"] description] UTF8String]);
            result = 0;
        } else if ([command isEqualToString:@"logs"]) {
            NSDictionary *reply = nil;
            if (run([NSDictionary dictionaryWithObject:@"logs" forKey:@"command"], 5.0, &reply)) goto done;
            printf("%s", [[reply objectForKey:@"logs"] UTF8String]);
            result = 0;
        } else if ([command isEqualToString:@"ping"]) {
            NSDictionary *reply = nil;
            if (run([NSDictionary dictionaryWithObject:@"ping" forKey:@"command"], 3.0, &reply)) goto done;
            printf("pong\n");
            result = 0;
        } else {
            usage();
        }
    }
done:
    [pool drain];
    return result;
}
