#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

/* Optional ARM-only probe, linked into a separate diagnostic executable. */
#ifndef __arm__
#error This sampler requires ARM Linux ucontext registers.
#endif

#define BINS 65536
_Static_assert(__atomic_always_lock_free(4, 0), "Sampler counters must be lock-free.");
extern char __executable_start;
static uint32_t pc_bins[BINS], lr_bins[BINS], outside[2], calls[4];
static int output = -1;

static void record(uint32_t *bins, uintptr_t address, unsigned which) {
	uintptr_t offset = address - (uintptr_t)&__executable_start;
	if(offset / 4 < BINS) __atomic_fetch_add(&bins[offset / 4], 1, __ATOMIC_RELAXED);
	else __atomic_fetch_add(&outside[which], 1, __ATOMIC_RELAXED);
}

static void sample(int signal, siginfo_t *info, void *context) {
	(void)signal;
	(void)info;
	ucontext_t *uc = context;
	record(pc_bins, uc->uc_mcontext.arm_pc, 0);
	record(lr_bins, uc->uc_mcontext.arm_lr, 1);
}

static void write_all(const void *data, size_t size) {
	const unsigned char *p = data;
	while(size) {
		ssize_t n = write(output, p, size);
		if(n < 0 && errno == EINTR) continue;
		if(n <= 0) _exit(2);
		p += n;
		size -= n;
	}
}

static void dump(int signal) {
	(void)signal;
	int saved_errno = errno;
	struct itimerval stop = {0};
	setitimer(ITIMER_PROF, &stop, NULL);
	uint32_t header[8] = {0x50524331, (uintptr_t)&__executable_start, 4, BINS};
	for(unsigned i=0; i<4; i++) header[i+4] = __atomic_load_n(&calls[i], __ATOMIC_RELAXED);
	write_all(header, sizeof header);
	write_all(pc_bins, sizeof pc_bins);
	write_all(lr_bins, sizeof lr_bins);
	write_all(outside, sizeof outside);
	errno = saved_errno;
}

__attribute__((constructor)) static void start(void) {
	const char *path = getenv("MICROSOCKS_PROFILE_OUT");
	if(!path) return;
	output = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if(output < 0) _exit(2);
	struct sigaction sa = {.sa_sigaction = sample, .sa_flags = SA_SIGINFO | SA_RESTART};
	sigemptyset(&sa.sa_mask);
	if(sigaction(SIGPROF, &sa, NULL)) _exit(2);
	sa.sa_handler = dump;
	sa.sa_flags = SA_RESTART;
	sigfillset(&sa.sa_mask);
	if(sigaction(SIGUSR1, &sa, NULL)) _exit(2);
	struct itimerval timer = {.it_interval = {.tv_usec = 10000}, .it_value = {.tv_usec = 10000}};
	if(setitimer(ITIMER_PROF, &timer, NULL)) _exit(2);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags) {
	__atomic_fetch_add(&calls[0], 1, __ATOMIC_RELAXED);
	return recvmsg(fd, msg, flags);
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags) {
	__atomic_fetch_add(&calls[1], 1, __ATOMIC_RELAXED);
	return sendmsg(fd, msg, flags);
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
	__atomic_fetch_add(&calls[2], 1, __ATOMIC_RELAXED);
	return sendto(fd, buf, n, flags, addr, len);
}

int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout) {
	__atomic_fetch_add(&calls[3], 1, __ATOMIC_RELAXED);
	return poll(fds, n, timeout);
}
