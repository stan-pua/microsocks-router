#define _GNU_SOURCE
#undef sendmmsg
#include <errno.h>
#include <sys/socket.h>

/* Inject queue-full and partial-send results into the real UDP relay path. */
int microsocks_test_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags) {
	static unsigned calls;
	if(__atomic_fetch_add(&calls, 1, __ATOMIC_RELAXED) % 3 == 0) {
		errno = EAGAIN;
		return -1;
	}
	return sendmmsg(fd, messages, count ? 1 : 0, flags);
}
