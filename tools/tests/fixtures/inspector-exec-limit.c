/* SPDX-License-Identifier: BSD-3-Clause */
/* No process limits, pledges or programs are changed by this fixture. */
#include <assert.h>
#include <string.h>
#include <sys/types.h>
#include <sys/resource.h>

static struct rlimit inherited;
static int step, fail_at;
int aeg_start_exec(void);

static int test_get(int which, struct rlimit *out) {
    assert(which == RLIMIT_NOFILE && step == 0);
    step = 1;
    *out = inherited;
    return fail_at == step ? -1 : 0;
}
static int test_set(int which, const struct rlimit *in) {
    assert(which == RLIMIT_NOFILE && step == 1);
    assert(inherited.rlim_cur < inherited.rlim_max);
    assert(in->rlim_cur == inherited.rlim_cur && in->rlim_max == inherited.rlim_cur);
    step = 2;
    return fail_at == step ? -1 : 0;
}
static int test_pledge(const char *before, const char *after) {
    assert(step == (inherited.rlim_cur == inherited.rlim_max ? 1 : 2));
    assert(!strcmp(before, "stdio rpath inet prot_exec exec"));
    assert(!strcmp(after, "stdio rpath inet prot_exec"));
    step = 3;
    return fail_at == step ? -1 : 0;
}
static int test_exec(const char *path, char *const argv[], char *const envp[]) {
    assert(step == 3 && !strcmp(path, "/usr/local/libexec/aegvium/inspector"));
    assert(argv[0] == path && !argv[1] && !envp[0]);
    step = 4;
    return -1;
}
int main(void) {
    inherited = (struct rlimit){128, 1024};
    for (fail_at = 1; fail_at <= 4; ++fail_at) {
        step = 0;
        assert(aeg_start_exec() == -1 && step == fail_at);
    }
    step = 0;
    inherited.rlim_max = inherited.rlim_cur;
    assert(aeg_start_exec() == -1 && step == 4);
    step = 0;
    inherited.rlim_max = 64;
    assert(aeg_start_exec() == -1 && step == 1);
    return 0;
}

#define getrlimit test_get
#define setrlimit test_set
#define pledge test_pledge
#define execve test_exec
