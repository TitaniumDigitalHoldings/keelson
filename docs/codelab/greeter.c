/*
 * greeter: a small QNX 8.0 resource manager, the example in docs/CODELAB.md.
 * It attaches /dev/greeting while it is root, then becomes its own account
 * and gives up every root ability for good. Reading /dev/greeting says who is
 * serving it:
 *
 *   cat /dev/greeting
 *
 * Usage: greeter -u uid -g gid
 */
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* iofunc.h first: it sets the OCB type that dispatch.h and resmgr.h use. */
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>

static iofunc_attr_t greeting_attr;
static char greeting[128];
static size_t greeting_len;

/* Every read gets the greeting, from the reader's own offset. */
static int io_read(resmgr_context_t *ctp, io_read_t *msg, iofunc_ocb_t *ocb)
{
    int rc = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (rc != EOK) {
        return rc;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    size_t offset = ocb->offset < 0 ? greeting_len : (size_t)ocb->offset;
    size_t left = offset < greeting_len ? greeting_len - offset : 0;
    size_t wanted = (size_t)_IO_READ_GET_NBYTES(msg);
    size_t nbytes = wanted < left ? wanted : left;
    _IO_SET_READ_NBYTES(ctp, nbytes);
    if (nbytes == 0) {
        return _RESMGR_NPARTS(0);
    }
    SETIOV(ctp->iov, greeting + offset, nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NPARTS(1);
}

/* Become uid:gid, then deny and lock every ability of the root domain, so
 * that even code that later gets this process back to user 0 could use no
 * root ability. Attaching a path needs root, so this runs after that. */
static int drop_root(uid_t uid, gid_t gid)
{
    if (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1) {
        return -1;
    }
    int rc = procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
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

int main(int argc, char **argv)
{
    long uid = 0;
    long gid = 0;
    int opt;
    while ((opt = getopt(argc, argv, "u:g:")) != -1) {
        int rc = -1;
        if (opt == 'u') {
            rc = parse_id(optarg, &uid);
        } else if (opt == 'g') {
            rc = parse_id(optarg, &gid);
        }
        if (rc == -1) {
            uid = 0;
            break;
        }
    }
    if (uid == 0 || gid == 0) {
        (void)fprintf(stderr, "usage: greeter -u uid -g gid\n");
        return EXIT_FAILURE;
    }

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("greeter: dispatch_create");
        return EXIT_FAILURE;
    }
    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read;
    iofunc_attr_init(&greeting_attr, S_IFNAM | 0444, NULL, NULL);
    resmgr_attr_t resmgr_attr;
    memset(&resmgr_attr, 0, sizeof resmgr_attr);
    resmgr_attr.nparts_max = 1;
    resmgr_attr.msg_max_size = 2048;
    int id = resmgr_attach(dpp, &resmgr_attr, "/dev/greeting", _FTYPE_ANY, 0, &connect_funcs, &io_funcs,
                           &greeting_attr);
    if (id == -1) {
        perror("greeter: resmgr_attach /dev/greeting");
        return EXIT_FAILURE;
    }
    if (drop_root((uid_t)uid, (gid_t)gid) == -1) {
        perror("greeter: dropping root");
        return EXIT_FAILURE;
    }
    int length = snprintf(greeting, sizeof greeting, "hello from greeter, pid %d, running as uid %d\n",
                          (int)getpid(), (int)getuid());
    if (length < 0 || (size_t)length >= sizeof greeting) {
        (void)fprintf(stderr, "greeter: greeting too long\n");
        return EXIT_FAILURE;
    }
    greeting_len = (size_t)length;
    greeting_attr.nbytes = (off_t)greeting_len;

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("greeter: dispatch_context_alloc");
        return EXIT_FAILURE;
    }
    for (;;) {
        dispatch_context_t *ready = dispatch_block(ctp);
        if (ready == NULL) {
            if (errno == EINTR) {
                continue;
            }
            perror("greeter: dispatch_block");
            return EXIT_FAILURE;
        }
        ctp = ready;
        dispatch_handler(ctp);
    }
}
