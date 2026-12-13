/* SPDX-License-Identifier: BSD-3-Clause */
/* Diskless OpenBSD test only. No installed paths, PID inputs or service gates.
 * The frontend test owns HAProxy. This process alone waits for both tests. */
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <endian.h>
#include <err.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "control_frame.h"
#include "launch_source_os.h"

struct child {
    pid_t pid;
    int fd;
};

static int64_t
millis(void)
{
    int64_t value;
    if (aeg_start_clock(&value) != 0)
        errx(1, "clock");
    return value;
}

static void
launch(struct child *p, const char *path, const char *test, uid_t user)
{
    int sv[2];
    char *const env[] = {"GOMAXPROCS=1", "PATH=/bin:/usr/bin", NULL};
    char *const args[] = {(char *)path, (char *)test, "-test.timeout=90s", NULL};

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 ||
        (p->pid = aeg_start_fork()) < 0)
        err(1, "launch");
    if (p->pid == 0) {
        if (dup2(sv[1], 3) < 0)
            _exit(101);
        closefrom(4);
        if (setgroups(0, NULL) != 0 || setresgid(user, user, user) != 0 ||
            setresuid(user, user, user) != 0)
            _exit(102);
        execve(path, args, env);
        _exit(103);
    }
    if (close(sv[1]) != 0)
        err(1, "child end");
    p->fd = sv[0];
}

static void
ready(struct child *p, char expected)
{
    char b;
    if (read(p->fd, &b, 1) != 1 || b != expected)
        errx(1, "missing %c readiness", expected);
}

/* Only a zero exit from the original fork is successful. A wait fault ends
 * this disposable run without adopting, signalling or retrying any PID. */
static int
terminal(struct child *p)
{
    int kind;
    pid_t got = aeg_start_wait(p->pid, &kind);
    if (got == 0)
        return 0;
    if (got != p->pid || kind != AEG_CHILD_EXIT_ZERO)
        errx(1, "wait outcome %d", kind);
    p->pid = 0;
    return 1;
}

static void
step(enum aeg_owner_event event)
{
    enum aeg_owner_intent intent;
    if (aeg_owner_step(event, millis(), &intent) != AEG_OK || intent != AEG_NONE)
        errx(1, "controller event %d", event);
}

int
main(void)
{
    struct utsname name;
    struct statfs root;
    struct child inspector, frontend;
    struct aeg_owner_view view;
    unsigned char frame[AEG_CONTROL_FRAME_SIZE];
    const char generation[] = "0123456789abcdef0123456789abcdef";
    int64_t start, elapsed;
    uint64_t epoch;

    if (uname(&name) != 0 || strcmp(name.release, "8.0") != 0 ||
        strstr(name.version, "RAMDISK_CD") == NULL ||
        statfs("/", &root) != 0 || strcmp(root.f_mntfromname, "/dev/rd0a") != 0 ||
        getuid() != 0 || geteuid() != 0)
        errx(1, "requires the stock 8.0 ramdisk");
    if (mkdir("/tmp/pair126", 0700) != 0 || chown("/tmp/pair126", 604, 604) != 0)
        err(1, "private frontend directory");
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR ||
        aeg_owner_prepare(generation, sizeof(generation)-1, millis()) != AEG_OK)
        errx(1, "prepare");
    launch(&inspector, "/usr/local/inspector.test", "-test.run=^TestPairInspector$", 65534);
    step(AEG_OWNED);
    ready(&inspector, 'I');
    launch(&frontend, "/usr/local/frontend.test", "-test.run=^TestPairFrontend$", 604);
    ready(&frontend, 'F');
    if (terminal(&inspector) || terminal(&frontend))
        errx(1, "premature exit");
    start = millis();
    alarm(4); /* Independent fail-stop for a wedged ACK or wait in this VM. */
    epoch = htobe64((uint64_t)start);
    if (write(frontend.fd, &epoch, sizeof(epoch)) != sizeof(epoch) ||
        aeg_owner_stop_at(start, millis()) != AEG_OK ||
        aeg_owner_take_stop_frame(millis(), frame) != AEG_OK ||
        write(inspector.fd, frame, sizeof(frame)) != sizeof(frame))
        errx(1, "submit");
    if (recv(inspector.fd, frame, sizeof(frame), MSG_WAITALL) != sizeof(frame) ||
        aeg_owner_accept_retired_ack(frame, sizeof(frame), millis()) != AEG_OK)
        errx(1, "inspector retirement");
    while (inspector.pid || frontend.pid) {
        if (inspector.pid && terminal(&inspector)) {
            step(AEG_WAIT_NORMAL);
            if (close(inspector.fd) != 0)
                err(1, "inspector close");
            step(AEG_CLOSED);
        }
        if (frontend.pid && terminal(&frontend) && close(frontend.fd) != 0)
            err(1, "frontend close");
        if (inspector.pid || frontend.pid)
            (void)poll(NULL, 0, 10);
    }
    elapsed = millis() - start;
    alarm(0);
    view = aeg_owner_get_view();
    if (view.phase != AEG_RECLAIMED || view.target != AEG_MET ||
        view.identity_fault || view.clock_fault || view.unsafe_fault ||
        !view.retired_ack || elapsed < 0 || elapsed >= 4000)
        errx(1, "joint shutdown failed after %lld ms", (long long)elapsed);
    printf("PAIR126 shutdown_ms=%lld\n", (long long)elapsed);
    return 0;
}
