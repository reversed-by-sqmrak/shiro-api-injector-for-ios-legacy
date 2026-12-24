#import "SIControl.h"
#include "shiro_control_io.h"
#include "shiro_paths.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static NSError *SIControlError(NSString *message) {
    NSDictionary *info = [NSDictionary dictionaryWithObject:message forKey:NSLocalizedDescriptionKey];
    return [NSError errorWithDomain:@"com.shiro.injector.control" code:1 userInfo:info];
}

static BOOL SIWriteAll(int fd, const void *bytes, size_t length) {
    const unsigned char *data = bytes;
    size_t done = 0;
    while (done < length) {
        ssize_t wrote = send(fd, data + done, length - done, MSG_NOSIGNAL);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) return NO;
        done += (size_t)wrote;
    }
    return YES;
}

static BOOL SIReadAll(int fd, void *bytes, size_t length) {
    unsigned char *data = bytes;
    size_t done = 0;
    while (done < length) {
        ssize_t got = recv(fd, data + done, length - done, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return NO;
        done += (size_t)got;
    }
    return YES;
}

@implementation SIControl

+ (NSDictionary *)request:(NSDictionary *)request timeout:(NSTimeInterval)timeout error:(NSError **)error {
    int fd = -1;
    struct sockaddr_un address;
    NSData *body = nil;
    NSData *reply = nil;
    NSDictionary *decoded = nil;
    unsigned char header[4];
    uint32_t length = 0;
    NSTimeInterval send_timeout = timeout > 0 ? timeout : 5.0;
    struct timeval limit;

    if (error) *error = nil;
    if (![request isKindOfClass:[NSDictionary class]]) {
        if (error) *error = SIControlError(@"Internal request error");
        return nil;
    }
    body = [NSJSONSerialization dataWithJSONObject:request options:0 error:NULL];
    if (!body || [body length] > SHIRO_CONTROL_MAX) {
        if (error) *error = SIControlError(@"The request is too large or cannot be encoded");
        return nil;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) *error = SIControlError(@"Cannot open the control socket");
        return nil;
    }
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
    limit.tv_sec = (time_t)send_timeout;
    limit.tv_usec = (suseconds_t)((send_timeout - (NSTimeInterval)limit.tv_sec) * 1000000.0);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof(address.sun_path), "%s", SHIRO_CONTROL_PATH);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(fd);
        if (error) *error = SIControlError(@"The shiro injector daemon is not running");
        return nil;
    }
    length = (uint32_t)[body length];
    header[0] = (unsigned char)(length >> 24);
    header[1] = (unsigned char)(length >> 16);
    header[2] = (unsigned char)(length >> 8);
    header[3] = (unsigned char)length;
    if (!SIWriteAll(fd, header, 4) || !SIWriteAll(fd, [body bytes], [body length]) ||
        !SIReadAll(fd, header, 4)) {
        close(fd);
        if (error) *error = SIControlError(@"The shiro injector daemon did not answer");
        return nil;
    }
    length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16) | ((uint32_t)header[2] << 8) | header[3];
    if (length == 0 || length > SHIRO_CONTROL_MAX) {
        close(fd);
        if (error) *error = SIControlError(@"The daemon returned an invalid reply");
        return nil;
    }
    reply = [NSMutableData dataWithLength:length];
    if (!SIReadAll(fd, (void *)[reply bytes], length)) {
        close(fd);
        if (error) *error = SIControlError(@"The daemon reply was cut short");
        return nil;
    }
    close(fd);
    decoded = [NSJSONSerialization JSONObjectWithData:reply options:0 error:NULL];
    if (![decoded isKindOfClass:[NSDictionary class]]) {
        if (error) *error = SIControlError(@"The daemon returned an invalid reply");
        return nil;
    }
    if ([[decoded objectForKey:@"ok"] isKindOfClass:[NSNumber class]] &&
        ![[decoded objectForKey:@"ok"] boolValue]) {
        NSString *message = [decoded objectForKey:@"error"];
        if (![message isKindOfClass:[NSString class]] || ![message length]) message = @"The daemon refused the request";
        if (error) *error = SIControlError(message);
        return nil;
    }
    return decoded;
}

@end
