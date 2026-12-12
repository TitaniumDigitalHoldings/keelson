/*
 * keelsond: the Keelson update agent as a QNX resource manager at /dev/ota.
 *
 *   cat /dev/ota              status: installed image, slot, trial, last event
 *   echo check > /dev/ota     run one Uptane update check (root only)
 *   echo healthy slot-b > /dev/ota
 *                             the service reports that it started, naming the
 *                             slot it runs from (the service's user ID only)
 *
 * The update logic is Rust (crates/keelson-ffi); this file is the QNX side:
 * the path name, message handling, a one-second timer pulse that lets the
 * agent end a trial whose window has passed, and giving up root once
 * /dev/ota is attached (DECISIONS D24).
 *
 * Usage: keelsond -u uid -g gid -s service_uid:service_gid [-c config.json]
 */
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
/* iofunc.h first: it sets the OCB type that dispatch.h and resmgr.h use. */
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>

#include "keelson.h"

#define STATUS_MAX 2048
#define COMMAND_MAX 32

static Keelson *agent;
static uid_t service_uid;
static iofunc_attr_t ota_attr;
/* The status text, refreshed whenever a reader starts at offset 0. It is
 * short, so a reader normally gets it whole in one read; two readers that
 * interleave small reads could see a newer text part way through. */
static char status_text[STATUS_MAX];
static size_t status_len;

static int io_read(resmgr_context_t *ctp, io_read_t *msg, iofunc_ocb_t *ocb)
{
    int rc = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (rc != EOK) {
        return rc;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (ocb->offset == 0) {
        size_t full = keelson_status(agent, status_text, sizeof status_text);
        status_len = full < sizeof status_text ? full : sizeof status_text - 1;
        ocb->attr->nbytes = (off_t)status_len; /* at most STATUS_MAX */
    }
    size_t offset = ocb->offset < 0 ? status_len : (size_t)ocb->offset;
    size_t left = offset < status_len ? status_len - offset : 0;
    size_t wanted = (size_t)_IO_READ_GET_NBYTES(msg);
    size_t nbytes = wanted < left ? wanted : left;
    _IO_SET_READ_NBYTES(ctp, nbytes);
    if (nbytes == 0) {
        return _RESMGR_NPARTS(0);
    }
    SETIOV(ctp->iov, status_text + offset, nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NPARTS(1);
}

/* The effective user ID of the client that sent the current message. The
 * information goes into a structure on the stack: nothing is allocated
 * while a request is handled (RULEBOOK S10). */
static int client_euid(resmgr_context_t *ctp, uid_t *euid)
{
    struct _client_info info;
    int rc = ConnectClientInfo_r(ctp->info.scoid, &info, 0);
    if (rc != EOK) {
        return -rc;
    }
    *euid = info.cred.euid;
    return EOK;
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, iofunc_ocb_t *ocb)
{
    int rc = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (rc != EOK) {
        return rc;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t nbytes = (size_t)_IO_WRITE_GET_NBYTES(msg);
    size_t header = (size_t)ctp->offset + sizeof msg->i;
    if ((size_t)ctp->info.srcmsglen < header || nbytes > (size_t)ctp->info.srcmsglen - header) {
        return EBADMSG; /* claims more data than the message carries */
    }
    char command[COMMAND_MAX];
    if (nbytes >= sizeof command) {
        return EINVAL;
    }
    if (resmgr_msgget(ctp, command, nbytes, sizeof msg->i) != (ssize_t)nbytes) {
        return EBADMSG;
    }
    command[nbytes] = '\0';
    command[strcspn(command, "\r\n")] = '\0';

    uid_t euid;
    rc = client_euid(ctp, &euid);
    if (rc != EOK) {
        return rc;
    }
    int result;
    if (strcmp(command, "check") == 0) {
        if (euid != 0) {
            return EPERM;
        }
        result = keelson_check(agent);
    } else if (strncmp(command, "healthy ", strlen("healthy ")) == 0) {
        if (euid != service_uid) {
            return EPERM;
        }
        result = keelson_healthy(agent, command + strlen("healthy "));
    } else {
        return EINVAL;
    }
    if (result != 0) {
        return EIO;
    }
    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return _RESMGR_NPARTS(0);
}

static int on_tick(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)ctp;
    (void)code;
    (void)flags;
    (void)handle;
    switch (keelson_tick(agent)) {
    case 1:
        (void)fprintf(stderr, "keelsond: the image on trial did not report healthy; rolled back\n");
        break;
    case -1:
        (void)fprintf(stderr, "keelsond: tick failed; the next tick tries again\n");
        break;
    default:
        break;
    }
    return 0;
}

/* Delivers a pulse to our own channel once a second. */
static int start_ticks(dispatch_t *dpp)
{
    int code = pulse_attach(dpp, MSG_FLAG_ALLOC_PULSE, 0, on_tick, NULL);
    if (code == -1) {
        return -1;
    }
    int coid = message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
    if (coid == -1) {
        return -1;
    }
    struct sigevent event;
    SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT, code, 0);
    timer_t timer;
    if (timer_create(CLOCK_MONOTONIC, &event, &timer) == -1) {
        return -1;
    }
    struct itimerspec period = {.it_value = {1, 0}, .it_interval = {1, 0}};
    return timer_settime(timer, 0, &period, NULL);
}

/* Becomes uid:gid for good. The one power kept is to become the service's
 * account and no other, so the agent can signal the service's processes and
 * the service's launcher starts the new image (DECISIONS D25). Every ability
 * of the root domain is then denied and locked. Called after /dev/ota is
 * attached, which is the only step that needs root. */
static int drop_root(uid_t uid, gid_t gid, uid_t to_uid, gid_t to_gid)
{
    /* One ability operation per line. */
    /* clang-format off */
    int rc = procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETUID,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_LOCK | PROCMGR_AID_SETUID,
        (uint64_t)to_uid, (uint64_t)to_uid,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETGID,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_LOCK | PROCMGR_AID_SETGID,
        (uint64_t)to_gid, (uint64_t)to_gid,
        PROCMGR_AID_EOL);
    /* clang-format on */
    if (rc != EOK) {
        errno = rc;
        return -1;
    }
    if (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1) {
        return -1;
    }
    rc = procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    if (rc != EOK) {
        errno = rc;
        return -1;
    }
    return 0;
}

static int parse_id(const char *text, long *id)
{
    char *end;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value <= 0 || value > INT_MAX) {
        return -1;
    }
    *id = value;
    return 0;
}

/* Parses "uid:gid". */
static int parse_account(const char *text, long *uid, long *gid)
{
    char part[16];
    const char *colon = strchr(text, ':');
    if (colon == NULL || (size_t)(colon - text) >= sizeof part) {
        return -1;
    }
    memcpy(part, text, (size_t)(colon - text));
    part[colon - text] = '\0';
    return parse_id(part, uid) == 0 && parse_id(colon + 1, gid) == 0 ? 0 : -1;
}

static void usage(void)
{
    (void)fprintf(stderr, "usage: keelsond -u uid -g gid -s service_uid:service_gid [-c config.json]\n");
    exit(EXIT_FAILURE);
}

int main(int argc, char **argv)
{
    const char *config = "/system/etc/keelson/config.json";
    long uid = 0, gid = 0, service = 0, service_gid = 0;
    int opt;
    while ((opt = getopt(argc, argv, "c:u:g:s:")) != -1) {
        switch (opt) {
        case 'c':
            config = optarg;
            break;
        case 'u':
            if (parse_id(optarg, &uid) == -1) {
                usage();
            }
            break;
        case 'g':
            if (parse_id(optarg, &gid) == -1) {
                usage();
            }
            break;
        case 's':
            if (parse_account(optarg, &service, &service_gid) == -1) {
                usage();
            }
            break;
        default:
            usage();
        }
    }
    /* The service must not share the agent's account, or it could write the
     * agent's state. */
    if (uid == 0 || gid == 0 || service == 0 || service == uid || service_gid == gid) {
        usage();
    }
    service_uid = (uid_t)service;

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("keelsond: dispatch_create");
        return EXIT_FAILURE;
    }
    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read;
    io_funcs.write = io_write;
    /* Anyone may read the status and write a command; io_write decides who
     * may give which command. */
    iofunc_attr_init(&ota_attr, S_IFNAM | 0666, NULL, NULL);
    resmgr_attr_t resmgr_attr;
    memset(&resmgr_attr, 0, sizeof resmgr_attr);
    resmgr_attr.nparts_max = 1;
    resmgr_attr.msg_max_size = 2048;
    int id =
        resmgr_attach(dpp, &resmgr_attr, "/dev/ota", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &ota_attr);
    if (id == -1) {
        perror("keelsond: resmgr_attach /dev/ota");
        return EXIT_FAILURE;
    }
    if (start_ticks(dpp) == -1) {
        perror("keelsond: timer");
        return EXIT_FAILURE;
    }
    if (drop_root((uid_t)uid, (gid_t)gid, (uid_t)service, (gid_t)service_gid) == -1) {
        perror("keelsond: dropping root");
        return EXIT_FAILURE;
    }

    char error[256];
    agent = keelson_open(config, (int)service, (int)service_gid, error, sizeof error);
    if (agent == NULL) {
        (void)fprintf(stderr, "keelsond: %s\n", error);
        return EXIT_FAILURE;
    }
    (void)fprintf(stderr, "keelsond: serving /dev/ota as uid %ld\n", uid);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("keelsond: dispatch_context_alloc");
        return EXIT_FAILURE;
    }
    for (;;) {
        dispatch_context_t *ready = dispatch_block(ctp);
        if (ready == NULL) {
            if (errno == EINTR) {
                continue;
            }
            perror("keelsond: dispatch_block");
            return EXIT_FAILURE;
        }
        ctp = ready;
        dispatch_handler(ctp);
    }
}
