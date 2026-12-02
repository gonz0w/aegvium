/* SPDX-License-Identifier: BSD-3-Clause */
/* Included only in explicit AEG_INSPECTOR_SOURCE builds. It owns the actual
 * fork receipt and private parent endpoint; no supplied PID/FD/provider exists.
 * The fixed source caller remains below an immutable false qualification gate. */
#include "launch_source_os.h"
#include "control_frame.h"
#include <errno.h>

static struct {
    bool attempted, terminal, no_child, lost, prepared, start_failed;
    bool closed, settlement_attempted;
    enum aeg_owner_terminal terminal_kind;
    bool exited_zero;
    pid_t child;
    size_t start_at, ack_at;
    unsigned char start[112], ack[64];
} source_launch;

static int source_event(enum aeg_owner_event e) {
    int64_t now; enum aeg_owner_intent ignored;
    if (aeg_start_clock(&now)!=0) {
        /* Preserve the actual Owned/terminal/identity observation even when
         * time becomes untrustworthy. Never lose the sole kernel fork receipt. */
        (void)aeg_owner_step(e,-1,&ignored);
        return AEG_NATIVE_UNCERTAIN;
    }
    return aeg_owner_step(e,now,&ignored)==AEG_OK ? AEG_NATIVE_OK : AEG_NATIVE_STATE;
}

int aeg_native_spawn_source(void) {
    struct aeg_owner_view owner=aeg_owner_get_view();
    struct aeg_storage_view storage=aeg_storage_get_view();
    uid_t uid=0; gid_t gid=0; pid_t pid; int observed, closed;
    if (source_launch.attempted) return AEG_NATIVE_STATE;
    source_launch.attempted=true;
    if (construction.view.phase!=AEG_NATIVE_PAIR || construction.view.uncertain ||
        !construction.view.bootstrap_written || !storage.committed || storage.uncertain ||
        owner.phase!=AEG_RESERVED || owner.stopped || !owner.held ||
        aeg_start_identity(&uid,&gid)!=0 || uid==0 || uid==(uid_t)-1 ||
        gid==0 || gid==(gid_t)-1) return AEG_NATIVE_STATE;
    pid=aeg_start_fork();
    if (pid==0) {
        if (aeg_native_child_prepare(uid,gid)==AEG_NATIVE_OK)
            (void)aeg_start_exec();
        aeg_start_child_exit(); /* Failed preparation/exec cannot return to S. */
    }
    if (pid<0) {
        source_launch.no_child=true;
        (void)source_event(AEG_NO_CHILD);
        return AEG_NATIVE_OS;
    }
    source_launch.child=pid; /* Sole origin: the positive actual fork return. */
    observed=source_event(AEG_OWNED);
    closed=aeg_native_parent_prepare(); /* Preserve cleanup even on clock fault. */
    return observed==AEG_NATIVE_OK ? closed : AEG_NATIVE_UNCERTAIN;
}

int aeg_native_prepared_source(void) {
    ssize_t n; size_t left;
    if (source_launch.child<=0 || source_launch.terminal || source_launch.lost ||
        source_launch.prepared || source_launch.start_failed ||
        construction.view.phase!=AEG_NATIVE_PARENT || construction.view.uncertain)
        return AEG_NATIVE_STATE;
    left=sizeof(source_launch.start)-source_launch.start_at;
    n=aeg_start_read(construction.fd[construction.parent],
        source_launch.start+source_launch.start_at,left);
    if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return AEG_NATIVE_PENDING;
    if (n<=0 || (size_t)n>left) goto failed;
    source_launch.start_at+=(size_t)n;
    if (source_launch.start_at<sizeof(source_launch.start)) return AEG_NATIVE_PENDING;
    if (memcmp(source_launch.start,"AGSTART1",8)!=0 ||
        memcmp(source_launch.start+8,construction.expected_start,104)!=0) goto failed;
    source_launch.prepared=true;
    return AEG_NATIVE_OK; /* Same-child diagnostic only; never Ready/allow. */
failed:
    source_launch.start_failed=true;
    (void)source_event(AEG_CONTROL_FAULT);
    return AEG_NATIVE_UNCERTAIN;
}

static int observe_child(bool *interrupted) {
    int kind=AEG_CHILD_NONE;
    pid_t observed;
    if (source_launch.child<=0 || source_launch.terminal || source_launch.lost)
        return AEG_NATIVE_STATE;
    observed=aeg_start_wait(source_launch.child,&kind);
    if (observed==0) return AEG_NATIVE_PENDING;
    if (observed<0 && errno==EINTR) {
        if (interrupted!=NULL) *interrupted=true;
        return AEG_NATIVE_PENDING;
    }
    if (observed!=source_launch.child || kind<AEG_CHILD_EXIT_ZERO || kind>AEG_CHILD_EXIT_NONZERO) {
        source_launch.lost=true;
        (void)source_event(AEG_WAIT_LOST);
        return AEG_NATIVE_UNCERTAIN; /* Never signal after wait identity loss. */
    }
    if (kind==AEG_CHILD_STOPPED) return source_event(AEG_WAIT_STOPPED);
    source_launch.terminal=true;
    source_launch.exited_zero=kind==AEG_CHILD_EXIT_ZERO;
    source_launch.terminal_kind=kind==AEG_CHILD_SIGNALED ? AEG_SIGNAL_EXIT : AEG_NORMAL_EXIT;
    return source_event(kind==AEG_CHILD_SIGNALED ? AEG_WAIT_SIGNAL : AEG_WAIT_NORMAL);
}

int aeg_native_wait_source(void) {
    return observe_child(NULL);
}

int aeg_native_stop_epoch_source(int64_t origin) {
    int64_t now;
    if(source_launch.child<=0 || source_launch.terminal || source_launch.lost) return AEG_NATIVE_STATE;
    if(aeg_start_clock(&now)!=0) return AEG_NATIVE_UNCERTAIN;
    return aeg_owner_stop_at(origin,now)==AEG_OK ? AEG_NATIVE_OK : AEG_NATIVE_STATE;
}

int aeg_native_stop_source(void) {
    unsigned char frame[64]; int64_t now;
    bool interrupted=false;
    int observed;
    if (source_launch.child<=0 || source_launch.terminal || source_launch.lost)
        return AEG_NATIVE_STATE;
    if (source_event(AEG_STOP)!=AEG_NATIVE_OK) return AEG_NATIVE_UNCERTAIN;
    /* Observe the original child before attributing its exit to this stop. */
    observed=observe_child(&interrupted);
    if (observed!=AEG_NATIVE_OK && observed!=AEG_NATIVE_PENDING) return observed;
    if (source_launch.terminal) return AEG_NATIVE_STATE;
    if (aeg_start_clock(&now)!=0) return AEG_NATIVE_UNCERTAIN;
    if (aeg_owner_take_stop_frame(now,frame)!=AEG_OK) return AEG_NATIVE_STATE;
    if (aeg_os_bootstrap_send(construction.fd[construction.parent],frame,64)!=64) {
        (void)source_event(AEG_CONTROL_FAULT);
        return AEG_NATIVE_UNCERTAIN;
    }
    /* An interrupted pre-stop wait cannot establish ordering. Still notify
     * the child, then report uncertainty to the supervisor. */
    return interrupted ? AEG_NATIVE_UNCERTAIN : AEG_NATIVE_OK;
}

int aeg_native_tick_source(void) {
    struct aeg_owner_view owner; enum aeg_owner_intent intent;
    int64_t now; ssize_t n; int waited, rc, saved;
    if (source_launch.child<=0 || source_launch.lost) return AEG_NATIVE_STATE;
    if (!source_launch.terminal) {
        waited=aeg_native_wait_source();
        if (waited!=AEG_NATIVE_OK && waited!=AEG_NATIVE_PENDING) return waited;
    }
    if (source_launch.terminal)
        return source_launch.exited_zero ? AEG_NATIVE_OK : AEG_NATIVE_OS;
    (void)source_event(AEG_TICK); /* Clock failure must not block owned escalation. */
    owner=aeg_owner_get_view();
    if (owner.stopped && owner.stop_claimed && !owner.retired_ack && !owner.kill_claimed &&
        !owner.unsafe_fault && source_launch.ack_at<64) {
        n=aeg_start_read(construction.fd[construction.parent],source_launch.ack+source_launch.ack_at,
            64-source_launch.ack_at);
        if (n>0 && (size_t)n<=64-source_launch.ack_at) {
            source_launch.ack_at+=(size_t)n;
            if (source_launch.ack_at==64 && aeg_start_clock(&now)==0)
                (void)aeg_owner_accept_retired_ack(source_launch.ack,64,now);
        } else if (n==0 || n>0 || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR))
            (void)source_event(AEG_CONTROL_FAULT);
    }
    if (aeg_start_clock(&now)!=0) now=-1; /* Controller records fault and permits kill. */
    if (aeg_owner_step(AEG_TAKE_KILL,now,&intent)!=AEG_OK) return AEG_NATIVE_STATE;
    if (intent==AEG_SEND_KILL) {
        rc=aeg_start_kill(source_launch.child); saved=errno;
        (void)source_event(rc==0 ? AEG_SIGNAL_SENT_EVENT :
            saved==ESRCH ? AEG_SIGNAL_MISSING_EVENT : AEG_SIGNAL_DENIED_EVENT);
    }
    return AEG_NATIVE_OK; /* Kill/ACK never count as terminal or reclamation. */
}

int aeg_native_close_source(void) {
    int i; bool clean=true;
    if(source_launch.closed) return AEG_NATIVE_STATE;
    if (source_launch.no_child && !construction.view.uncertain) {
        for (i=0;i<NATIVE_SLOTS;i++) if (!close_slot(i)) clean=false;
        if(!clean) return AEG_NATIVE_UNCERTAIN;
        source_launch.closed=true; /* Actual closes, independent of clock. */
        return source_event(AEG_CLOSED);
    }
    if (!source_launch.terminal || source_launch.lost ||
        construction.view.uncertain || construction.view.phase!=AEG_NATIVE_PARENT)
        return AEG_NATIVE_STATE;
    for(i=0;i<NATIVE_SLOTS;i++) if(!close_slot(i)) clean=false;
    if(!clean) return AEG_NATIVE_UNCERTAIN;
    source_launch.closed=true;
    return source_event(AEG_CLOSED); /* Actual local close plus retained terminal. */
}

/* The sole production clean-history bridge. Diagnostic views/ACK/stop/exitcode
 * cannot create source_launch's actual fork/wait/close facts. No reset/recovery. */
int aeg_native_settle_source(void) {
    struct aeg_owner_view owner;
    int i;
    if(source_launch.settlement_attempted) return AEG_NATIVE_STATE;
    source_launch.settlement_attempted=true;
    if(!source_launch.attempted || !source_launch.closed || source_launch.lost ||
        construction.view.uncertain || construction.targets!=0 ||
        source_launch.terminal==source_launch.no_child)
        return AEG_NATIVE_STATE;
    if(source_launch.terminal && (source_launch.child<=0 ||
        (source_launch.terminal_kind!=AEG_NORMAL_EXIT && source_launch.terminal_kind!=AEG_SIGNAL_EXIT)))
        return AEG_NATIVE_STATE;
    if(source_launch.no_child && source_launch.child!=0) return AEG_NATIVE_STATE;
    for(i=0;i<NATIVE_SLOTS;i++) if(construction.fd[i]>=0) return AEG_NATIVE_STATE;
    owner=aeg_owner_get_view();
    if(owner.phase!=AEG_RECLAIMED || owner.held || owner.known_child ||
        owner.identity_fault || !owner.protocol_closed ||
        memcmp(owner.generation,construction.expected_start+8,32)!=0 ||
        owner.terminal!=(source_launch.no_child ? AEG_NO_CHILD_PROVED :
            source_launch.terminal_kind))
        return AEG_NATIVE_STATE;
    /* Clock/target/control faults remain unchanged. This records only qualified
     * physical cleanup, never timing success or service readiness. */
    return aeg_launch_storage_clean_source()==AEG_STORAGE_OK ?
        AEG_NATIVE_OK : AEG_NATIVE_UNCERTAIN;
}
