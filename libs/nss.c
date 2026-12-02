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

enum nss_status _nss_tcb_setspent(unused int stayopen)
{
	if (!tcbdir) {
		tcbdir = opendir(TCB_DIR);
		if (!tcbdir)
			return NSS_STATUS_UNAVAIL;

		return NSS_STATUS_SUCCESS;
	}

	rewinddir(tcbdir);
	return NSS_STATUS_SUCCESS;
}

static void close_tcbdir(void)
{
	if (tcbdir) {
		closedir(tcbdir);
		tcbdir = NULL;
	}
}

enum nss_status _nss_tcb_endspent(void)
{
	close_tcbdir();
	return NSS_STATUS_SUCCESS;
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
	if (!f) {
		saved_errno = errno;
		close(fd);
		errno = saved_errno;
	}

	return f;
}

enum nss_status _nss_tcb_getspnam_r(const char *name, struct spwd *result_buf,
    char *buffer, size_t buflen, int *errnop)
{
	struct spwd *result;
	FILE *f;
	char *file;
	int error;

	/* Disallow potentially-malicious user names */
	if (!is_valid_username(name)) {
		*errnop = ENOENT;
		return NSS_STATUS_NOTFOUND;
	}

	if (asprintf(&file, TCB_FMT, name) < 0) {
		/* Report a resource failure, not a request for a larger buffer. */
		*errnop = EAGAIN;
		return NSS_STATUS_TRYAGAIN;
	}

	f = tcb_safe_open(file, name);
	error = errno;
	free(file);
	if (!f) {
		*errnop = error;
		return error == ENOENT ? NSS_STATUS_NOTFOUND : NSS_STATUS_UNAVAIL;
	}

	/*
	 * The parser takes a result pointer slot, not an NSS error slot.
	 * Its return value is the error number and may differ from errno.
	 */
	error = fgetspent_r(f, result_buf, buffer, buflen, &result);
	fclose(f);
	/* Report success through the NSS status, not through errnop. */
	if (!error)
		return NSS_STATUS_SUCCESS;

	*errnop = error;
	switch (error) {
	case ENOENT:
		return NSS_STATUS_NOTFOUND;

	case EAGAIN:
	case ERANGE: /* glibc retries with a larger buffer */
		return NSS_STATUS_TRYAGAIN;

	default:
		return NSS_STATUS_UNAVAIL;
	}
}

enum nss_status _nss_tcb_getspent_r(struct spwd *result_buf,
    char *buffer, size_t buflen, int *errnop)
{
	struct dirent *result;
	off_t currpos;
	enum nss_status status;
	int error, saved_errno;

	if (!tcbdir) {
		*errnop = ENOENT;
		return NSS_STATUS_UNAVAIL;
	}

	for (;;) {
		currpos = telldir(tcbdir);
		saved_errno = errno;
		/* readdir returns NULL without setting errno at end of input. */
		errno = 0;
		result = readdir(tcbdir);
		if (!result) {
			error = errno;
			close_tcbdir();
			*errnop = error ? error : ENOENT;
			return error ? NSS_STATUS_UNAVAIL : NSS_STATUS_NOTFOUND;
		}
		errno = saved_errno;
		if (!strcmp(result->d_name, ".") ||
		    !strcmp(result->d_name, "..") || result->d_name[0] == ':')
			continue;

		status = _nss_tcb_getspnam_r(result->d_name, result_buf, buffer,
		    buflen, &error);
		/* A missing shadow entry does not end enumeration. */
		if (status != NSS_STATUS_NOTFOUND)
			break;
		errno = saved_errno;
	}
	if (status == NSS_STATUS_SUCCESS)
		return status;
	/* A retry must read the same entry rather than skip to the next one. */
	if (status == NSS_STATUS_TRYAGAIN)
		seekdir(tcbdir, currpos);
	else
		close_tcbdir();
	/* Publish the lookup error after cleanup: errnop may point to errno. */
	*errnop = error;
	return status;
}
