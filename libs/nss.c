#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <shadow.h>
#include <nss.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>

#include "tcb.h"
#include "attribute.h"

static __thread DIR *tcbdir = NULL;

int _nss_tcb_setspent(void)
{
	if (!tcbdir) {
		tcbdir = opendir(TCB_DIR);
		if (!tcbdir)
			return NSS_STATUS_UNAVAIL;

		return 1;
	}

	rewinddir(tcbdir);
	return 1;
}

static void close_tcbdir(void)
{
	if (tcbdir) {
		closedir(tcbdir);
		tcbdir = NULL;
	}
}

int _nss_tcb_endspent(void)
{
	close_tcbdir();
	return 1;
}

/******************************************************************************
IEEE Std 1003.1-2001 allows only the following characters to appear in group-
and usernames: letters, digits, underscores, periods, <at>-signs (@), and
dashes.  The name may not start with a dash or an "@" sign.  The "$" sign
is allowed at the end of usernames to allow typical Samba machine accounts.
******************************************************************************/
static int
is_valid_username (const char *un)
{
	if (!un || !*un || un[0] == '-' || un[0] == '@' ||
	    /* curdir || parentdir */
	    !strcmp(un, ".") || !strcmp(un, ".."))
		return 0;

	do {
		char c = *un++;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '.' ||
		    c == '@' || c == '_' || (!*un && c == '$')))
			return 0;
	} while (*un);

	return 1;
}

static FILE *tcb_safe_open(const char *file, const char *name)
{
	gid_t grplist[TCB_NGROUPS];
	struct tcb_privs tp = { grplist, TCB_NGROUPS, -1, -1, 0 };
	FILE *f;
	int fd, saved_errno;

	if (tcb_drop_priv_r(name, &tp))
		return NULL;
	fd = open(file, O_RDONLY | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW);
	saved_errno = errno;
	if (fd >= 0 && tcb_is_suspect(fd)) {
		close(fd);
		fd = -1;
		/* XXX: what would be the proper errno? */
		saved_errno = ENOENT;
	}
	tcb_gain_priv_r(&tp);
	errno = saved_errno;

	if (fd < 0)
		return 0;

	f = fdopen(fd, "r");
	if (!f)
		close(fd);

	return f;
}

int _nss_tcb_getspnam_r(const char *name, struct spwd *__result_buf,
    char *__buffer, size_t __buflen, unused struct spwd **__result)
{
	struct spwd *result;
	FILE *f;
	char *file;
	int error;

	/* Disallow potentially-malicious user names */
	if (!is_valid_username(name)) {
		errno = ENOENT;
		return NSS_STATUS_NOTFOUND;
	}

	if (asprintf(&file, TCB_FMT, name) < 0)
		return NSS_STATUS_TRYAGAIN;
	f = tcb_safe_open(file, name);
	free(file);
	if (!f)
		return errno == ENOENT ? NSS_STATUS_NOTFOUND : NSS_STATUS_UNAVAIL;

	/*
	 * The parser takes a result pointer slot, not an NSS error slot.
	 * Its return value is the error number and may differ from errno.
	 */
	error = fgetspent_r(f, __result_buf, __buffer, __buflen, &result);
	fclose(f);
	if (!error)
		return NSS_STATUS_SUCCESS;

	errno = error;
	switch (error) {
	case ENOENT:
		return NSS_STATUS_NOTFOUND;

	case ERANGE: /* glibc retries with a larger buffer */
		return NSS_STATUS_TRYAGAIN;

	default:
		return NSS_STATUS_UNAVAIL;
	}
}

int _nss_tcb_getspent_r(struct spwd *__result_buf,
    char *__buffer, size_t __buflen, struct spwd **__result)
{
	struct dirent *result;
	off_t currpos;
	int retval, error, saved_errno;

	if (!tcbdir) {
		errno = ENOENT;
		return NSS_STATUS_UNAVAIL;
	}

	do {
		currpos = telldir(tcbdir);
		saved_errno = errno;
		/* readdir returns NULL without setting errno at end of input. */
		errno = 0;
		result = readdir(tcbdir);
		if (!result) {
			error = errno;
			close_tcbdir();
			errno = error ? error : ENOENT;
			return error ? NSS_STATUS_UNAVAIL : NSS_STATUS_NOTFOUND;
		}
		errno = saved_errno;
	} while (!strcmp(result->d_name, ".") ||
	    !strcmp(result->d_name, "..") || result->d_name[0] == ':');

	retval = _nss_tcb_getspnam_r(result->d_name, __result_buf, __buffer,
	    __buflen, __result);

	switch (retval) {
	case NSS_STATUS_SUCCESS:
		return NSS_STATUS_SUCCESS;

	case NSS_STATUS_TRYAGAIN:
		saved_errno = errno;
		seekdir(tcbdir, currpos);
		errno = saved_errno;
		return NSS_STATUS_TRYAGAIN;

	default:
		saved_errno = errno;
		close_tcbdir();
		errno = saved_errno;
		return retval;
	}
}
