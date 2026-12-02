#define _GNU_SOURCE
#include <errno.h>
#include <sys/time.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <grp.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/fsuid.h>
#include <sys/syscall.h>

#include "tcb.h"
#include "attribute.h"

#define TIMEOUT				1
#define TRIES				15

#define LOCK_SUFFIX			".lock"

static void setup_timer(void);
static void unsetup_timer(void);

static int lockfd = -1;

static int set_close_on_exec(int fd)
{
	int flags = fcntl(fd, F_GETFD, 0);
	if (flags == -1)
		return -1;
	flags |= FD_CLOEXEC;
	return fcntl(fd, F_SETFD, flags);
}

static int do_lock(int fd)
{
	struct flock fl;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	return fcntl(fd, F_SETLKW, &fl);
}

static void setup_timer()
{
	struct itimerval v = {
		{TIMEOUT, 0},
		{TIMEOUT, 0}
	};
	setitimer(ITIMER_REAL, &v, 0);
}

static void unsetup_timer()
{
	struct itimerval v = {
		{0, 0},
		{0, 0}
	};
	setitimer(ITIMER_REAL, &v, 0);
}

static void alarm_catch(unused int sig)
{
	/* does nothing, but fcntl F_SETLKW will fail with EINTR */
}

int lckpwdf_tcb(const char *file)
{
	struct sigaction act, oldact;
	sigset_t set, oldset;
	char *lockfile;
	int i;

	if (lockfd != -1)
		return -1;

	if (asprintf(&lockfile, "%s%s", file, LOCK_SUFFIX) < 0)
		return -1;
	lockfd = open(lockfile,
	    O_CREAT | O_WRONLY | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW, 0600);
	free(lockfile);
	if (lockfd == -1)
		return -1;

	if (set_close_on_exec(lockfd) == -1)
		goto cleanup_fd;

	memset(&act, 0, sizeof(act));
	act.sa_handler = alarm_catch;
	act.sa_flags = 0; /* no SA_RESTART */
	sigfillset(&act.sa_mask);
	if (sigaction(SIGALRM, &act, &oldact) == -1)
		goto cleanup_fd;

	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	if (sigprocmask(SIG_UNBLOCK, &set, &oldset) == -1)
		goto cleanup_sig;

	setup_timer();

	for (i = 0; i < TRIES; i++) {
		if (do_lock(lockfd) == 0) {
			unsetup_timer();
			sigprocmask(SIG_SETMASK, &oldset, NULL);
			sigaction(SIGALRM, &oldact, NULL);
			return 0;
		}
		if (errno != EINTR)
			break;
	}

	unsetup_timer();
	sigprocmask(SIG_SETMASK, &oldset, NULL);

cleanup_sig:
	sigaction(SIGALRM, &oldact, NULL);

cleanup_fd:
	close(lockfd);
	lockfd = -1;
	return -1;
}

int ulckpwdf_tcb(void)
{
	if (lockfd == -1)
		return -1;

	if (close(lockfd) == -1) {
		lockfd = -1;
		return -1;
	}
	lockfd = -1;

	return 0;
}

/*
 * The setters normally return the previous ID even when a change is
 * refused.  Call twice to verify the change.  If the syscall itself
 * returns an error, glibc translates it into -1 and sets errno.  Check
 * for both and clear errno before each call to rule out stale errors.
 */
static int ch_uid(uid_t uid, uid_t *save)
{
	int rc, saved_errno = errno;

	errno = 0;
	rc = setfsuid(uid);
	if (rc == -1 && errno)
		return 0;
	if (save)
		*save = (uid_t) rc;

	errno = 0;
	rc = setfsuid(uid);
	if (rc == -1 && errno)
		return 0;
	if ((uid_t) rc != uid) {
		errno = EPERM;
		return 0;
	}
	errno = saved_errno;
	return 1;
}
static int ch_gid(gid_t gid, gid_t *save)
{
	int rc, saved_errno = errno;

	errno = 0;
	rc = setfsgid(gid);
	if (rc == -1 && errno)
		return 0;
	if (save)
		*save = (gid_t) rc;

	errno = 0;
	rc = setfsgid(gid);
	if (rc == -1 && errno)
		return 0;
	if ((gid_t) rc != gid) {
		errno = EPERM;
		return 0;
	}
	errno = saved_errno;
	return 1;
}

static int sys_setgroups(size_t size, const gid_t *list)
{
#ifdef SYS_setgroups32
	if (sizeof(*list) == 4)
		return syscall(SYS_setgroups32, size, list);
#endif
	return syscall(SYS_setgroups, size, list);
}

/*
 * In an unprivileged user namespace the linux kernel writes "deny" to
 * /proc/self/setgroups, after which setgroups(2) is permanently
 * denied for this process.  Used to disambiguate an EPERM from
 * setgroups(0, NULL): if this returns 0, the failure is the
 * kernel's permanent denial rather than a real error.
 */
static int setgroups_allowed(void)
{
#ifdef __linux__
	int fd;
	char buf[5];
	ssize_t n;

	fd = open("/proc/self/setgroups", O_RDONLY | O_NOCTTY);
	if (fd == -1)
		return 1;
	n = read(fd, buf, 5);
	close(fd);
	if (n != 5)
		return 1;
	return memcmp(buf, "deny\n", 5) != 0;
#else
	return 1;
#endif
}

#define PRIV_MAGIC			0x1004000a
#define PRIV_MAGIC_NONROOT		0xdead000a
#define PRIV_MAGIC_NOSETGROUPS		0xbeef000a

int tcb_drop_priv_r(const char *name, struct tcb_privs *p)
{
	int res;
	unsigned int magic = PRIV_MAGIC;
	struct stat st;
	gid_t shadow_gid = -1;
	char *dir;

	if (p->is_dropped) {
		errno = EINVAL;
		return -1;
	}

/* if not root, we can do nothing and in fact we do not care */
	if (geteuid()) {
		p->is_dropped = PRIV_MAGIC_NONROOT;
		return 0;
	}

	if (stat(TCB_DIR, &st))
		return -1;

	shadow_gid = st.st_gid;

	if (asprintf(&dir, "%s/%s", TCB_DIR, name) < 0)
		return -1;
	if (stat(dir, &st)) {
		free(dir);
		return -1;
	}
	free(dir);

	res = getgroups(p->number_of_groups, p->grplist);
	if (res < 0 || res > p->number_of_groups)
		return -1;

	p->number_of_groups = res;

	/*
	 * Try to clear the supplementary group list.  In a user namespace
	 * where /proc/self/setgroups is "deny", setgroups(2) is permanently
	 * denied and the call returns EPERM.  In that case the kernel
	 * guarantees the caller did not gain any group via the namespace
	 * mechanism, so it is safe to leave the list in place; we record
	 * this via PRIV_MAGIC_NOSETGROUPS so tcb_gain_priv_r() skips the
	 * matching setgroups() call.
	 */
	if (sys_setgroups(0, NULL) == -1) {
		int saved_errno = errno;
		if (errno != EPERM || setgroups_allowed()) {
			errno = saved_errno;
			return -1;
		}
		magic = PRIV_MAGIC_NOSETGROUPS;
	}

	if (!ch_gid(shadow_gid, &p->old_gid))
		return -1;
	if (!ch_uid(st.st_uid, &p->old_uid))
		return -1;

	p->is_dropped = magic;
	return 0;
}

int tcb_gain_priv_r(struct tcb_privs *p)
{
	switch (p->is_dropped) {
	case PRIV_MAGIC_NONROOT:
		p->is_dropped = 0;
		return 0;

	case PRIV_MAGIC:
	case PRIV_MAGIC_NOSETGROUPS:
		break;

	default:
		errno = EINVAL;
		return -1;
	}

	if (!ch_uid(p->old_uid, NULL))
		return -1;
	if (!ch_gid(p->old_gid, NULL))
		return -1;
	if (p->is_dropped != PRIV_MAGIC_NOSETGROUPS &&
	    sys_setgroups(p->number_of_groups, p->grplist) == -1)
		return -1;

	p->is_dropped = 0;
	return 0;
}

static struct tcb_privs *get_thread_local_privs(void)
{
	static __thread gid_t grplist[TCB_NGROUPS];
	static __thread struct tcb_privs privs = { NULL, 0, -1, -1, 0 };
	/* no need to conditionalize here */
	privs.grplist = grplist;
	return &privs;
}

int tcb_drop_priv(const char *name)
{
	struct tcb_privs *privs = get_thread_local_privs();
	privs->number_of_groups = TCB_NGROUPS;
	return tcb_drop_priv_r(name, privs);
}

int tcb_gain_priv()
{
	return tcb_gain_priv_r(get_thread_local_privs());
}

int tcb_is_suspect(int fd)
{
	struct stat st;

	if (fstat(fd, &st) || !S_ISREG(st.st_mode))
		return -1;

	return 0;
}
