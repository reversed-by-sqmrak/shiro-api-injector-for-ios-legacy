#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* launchd normally starts the daemon. an install on an old firmware whose
   launchd socket is gone still needs a running daemon, so the package runs
   this once. the child detaches before the postinst returns and the daemon's
   own lock makes a second copy harmless */

int main(void) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child > 0) return 0;
    (void)setsid();
    {
        int nullfd = open("/dev/null", O_RDWR);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDIN_FILENO);
            (void)dup2(nullfd, STDOUT_FILENO);
            (void)dup2(nullfd, STDERR_FILENO);
            if (nullfd > STDERR_FILENO) close(nullfd);
        }
    }
    (void)chdir("/");
    execl("/usr/bin/shiroinjectord", "shiroinjectord", (char *)NULL);
    _exit(1);
}
