#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* Benchmark-only: UDP framing stays in iperf, without another forwarding process. */
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static int (*real_close)(int);
static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static pthread_once_t once = PTHREAD_ONCE_INIT;
static struct {
	int control;
	unsigned char header[10];
} datagrams[4096];

static void resolve_connect(void) {
	real_connect = dlsym(RTLD_NEXT, "connect");
	real_close = dlsym(RTLD_NEXT, "close");
	real_read = dlsym(RTLD_NEXT, "read");
	real_write = dlsym(RTLD_NEXT, "write");
	real_recv = dlsym(RTLD_NEXT, "recv");
	real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
	real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
}

static int transfer(int fd, unsigned char *buf, size_t len, int writing) {
	while(len) {
		ssize_t n = writing ? send(fd, buf, len, MSG_NOSIGNAL) : recv(fd, buf, len, 0);
		if(n < 0 && errno == EINTR) continue;
		if(n <= 0) {
			if(!n) errno = ECONNRESET;
			return -1;
		}
		buf += n;
		len -= n;
	}
	return 0;
}

static int negotiate(int fd, int target_port, struct sockaddr_in6 *relay) {
	const char *user = getenv("SOCKS_BENCH_USER"), *pass = getenv("SOCKS_BENCH_PASSWORD");
	unsigned char buf[520] = {5, 1, 0};
	int auth = user && pass;
	if(auth) { buf[1] = 2; buf[3] = 2; }
	if(transfer(fd, buf, auth ? 4 : 3, 1) || transfer(fd, buf, 2, 0)) return -1;
	if(buf[0] != 5) { errno = EPROTO; return -1; }
	if(buf[1] == 2 && auth) {
		size_t u = strlen(user), p = strlen(pass);
		if(u > 255 || p > 255) { errno = EINVAL; return -1; }
		buf[0] = 1; buf[1] = u;
		memcpy(buf+2, user, u);
		buf[2+u] = p;
		memcpy(buf+3+u, pass, p);
		if(transfer(fd, buf, 3+u+p, 1) || transfer(fd, buf, 2, 0)) return -1;
		if(buf[0] != 1 || buf[1]) { errno = EACCES; return -1; }
	} else if(buf[1]) { errno = EACCES; return -1; }
	unsigned char request[] = {5, 1, 0, 1, 127, 0, 0, 1, target_port>>8, target_port};
	if(relay) {
		request[1] = 3;
		memset(request+4, 0, 6);
	}
	if(transfer(fd, request, sizeof request, 1) || transfer(fd, buf, 4, 0)) return -1;
	if(buf[0] != 5 || buf[1] || buf[2]) { errno = ECONNREFUSED; return -1; }
	unsigned char atyp = buf[3];
	size_t size;
	if(buf[3] == 1) size = 6;
	else if(buf[3] == 4) size = 18;
	else if(buf[3] == 3) {
		if(transfer(fd, buf, 1, 0)) return -1;
		size = buf[0]+2;
	} else { errno = EPROTO; return -1; }
	if(transfer(fd, buf, size, 0)) return -1;
	if(relay) {
		*relay = (struct sockaddr_in6){.sin6_family = AF_INET6};
		if(atyp == 1) {
			relay->sin6_addr.s6_addr[10] = relay->sin6_addr.s6_addr[11] = 255;
			memcpy(relay->sin6_addr.s6_addr+12, buf, 4);
		} else if(atyp == 4) memcpy(&relay->sin6_addr, buf, 16);
		else { errno = EAFNOSUPPORT; return -1; }
		memcpy(&relay->sin6_port, buf+size-2, 2);
	}
	return 0;
}

int connect(int fd, const struct sockaddr *address, socklen_t length) {
	pthread_once(&once, resolve_connect);
	if(!real_connect) { errno = ENOSYS; return -1; }
	const char *host = getenv("SOCKS_BENCH_HOST"), *port = getenv("SOCKS_BENCH_PORT");
	const char *target = getenv("SOCKS_BENCH_TARGET_PORT");
	int target_port = target ? atoi(target) : 52012;
	int type = 0;
	socklen_t size = sizeof type;
	unsigned short destination = address->sa_family == AF_INET6 ?
		ntohs(((const struct sockaddr_in6 *)address)->sin6_port) :
		address->sa_family == AF_INET ? ntohs(((const struct sockaddr_in *)address)->sin_port) : 0;
	if(!host || !port || destination != target_port ||
	   getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) ||
	   (type != SOCK_STREAM && type != SOCK_DGRAM))
		return real_connect(fd, address, length);
	struct sockaddr_in6 proxy = {.sin6_family = AF_INET6, .sin6_port = htons(atoi(port))};
	if(address->sa_family != AF_INET6) { errno = EAFNOSUPPORT; return -1; }
	if(inet_pton(AF_INET6, host, &proxy.sin6_addr) != 1) {
		struct in_addr v4;
		if(inet_pton(AF_INET, host, &v4) != 1) { errno = EINVAL; return -1; }
		proxy.sin6_addr.s6_addr[10] = proxy.sin6_addr.s6_addr[11] = 255;
		memcpy(proxy.sin6_addr.s6_addr+12, &v4, sizeof v4);
	}
	if(type == SOCK_DGRAM) {
		if(fd < 0 || fd >= (int)(sizeof datagrams / sizeof datagrams[0])) {
			errno = EMFILE;
			return -1;
		}
		int control = socket(AF_INET6, SOCK_STREAM, 0);
		if(control < 0) return -1;
		struct timeval timeout = {.tv_sec = 5};
		setsockopt(control, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
		setsockopt(control, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
		struct sockaddr_in6 relay;
		if(real_connect(control, (struct sockaddr *)&proxy, sizeof proxy) ||
		   negotiate(control, target_port, &relay) ||
		   real_connect(fd, (struct sockaddr *)&relay, sizeof relay)) {
			int error = errno;
			real_close(control);
			errno = error;
			return -1;
		}
		unsigned char header[] = {0, 0, 0, 1, 127, 0, 0, 1, target_port>>8, target_port};
		memcpy(datagrams[fd].header, header, sizeof header);
		datagrams[fd].control = control+1;
		return 0;
	}
	int flags = fcntl(fd, F_GETFL);
	if(flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)) return -1;
	struct timeval old_send = {0}, old_recv = {0}, timeout = {.tv_sec = 5};
	size = sizeof old_send;
	getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &old_send, &size);
	size = sizeof old_recv;
	getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_recv, &size);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
	int result = real_connect(fd, (struct sockaddr *)&proxy, sizeof proxy);
	if(!result) result = negotiate(fd, target_port, 0);
	int error = errno;
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &old_send, sizeof old_send);
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &old_recv, sizeof old_recv);
	fcntl(fd, F_SETFL, flags);
	errno = error;
	return result;
}

static int is_datagram(int fd) {
	return fd >= 0 && fd < (int)(sizeof datagrams / sizeof datagrams[0]) &&
	       datagrams[fd].control;
}

static ssize_t receive_datagram(int fd, void *buffer, size_t length, int flags) {
	unsigned char header[10];
	struct iovec iov[] = {{header, sizeof header}, {buffer, length}};
	struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
	ssize_t n = real_recvmsg(fd, &msg, flags);
	if(n < 0) return n;
	if(n < 10 || header[0] || header[1] || header[2] || header[3] != 1) {
		errno = EPROTO;
		return -1;
	}
	return n-10;
}

ssize_t read(int fd, void *buffer, size_t length) {
	pthread_once(&once, resolve_connect);
	return is_datagram(fd) ? receive_datagram(fd, buffer, length, 0) :
	       real_read(fd, buffer, length);
}

ssize_t recv(int fd, void *buffer, size_t length, int flags) {
	pthread_once(&once, resolve_connect);
	return is_datagram(fd) ? receive_datagram(fd, buffer, length, flags) :
	       real_recv(fd, buffer, length, flags);
}

ssize_t write(int fd, const void *buffer, size_t length) {
	pthread_once(&once, resolve_connect);
	if(!is_datagram(fd)) return real_write(fd, buffer, length);
	struct iovec iov[] = {{datagrams[fd].header, 10}, {(void *)buffer, length}};
	struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2};
	ssize_t n = real_sendmsg(fd, &msg, MSG_NOSIGNAL);
	return n < 0 ? n : n-10;
}

int close(int fd) {
	pthread_once(&once, resolve_connect);
	if(is_datagram(fd)) {
		int control = datagrams[fd].control-1;
		datagrams[fd].control = 0;
		real_close(control);
	}
	return real_close(fd);
}
