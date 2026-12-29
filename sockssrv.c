/*
   MicroSocks - multithreaded, small, efficient SOCKS5 server.

   Copyright (C) 2017 rofl0r.

   This is the successor of "rocksocks5", and it was written with
   different goals in mind:

   - prefer usage of standard libc functions over homegrown ones
   - no artificial limits
   - do not aim for minimal binary size, but for minimal source code size,
     and maximal readability, reusability, and extensibility.

   as a result of that, ipv4, dns, and ipv6 is supported out of the box
   and can use the same code, while rocksocks5 has several compile time
   defines to bring down the size of the resulting binary to extreme values
   like 10 KB static linked when only ipv4 support is enabled.

   still, if optimized for size, *this* program when static linked against musl
   libc is not even 50 KB. that's easily usable even on the cheapest routers.

*/

#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>
#include <signal.h>
#include <poll.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include "server.h"
#include "sblist.h"
#include "udp.h"

/* timeout in microseconds on resource exhaustion to prevent excessive
   cpu usage. */
#ifndef FAILURE_TIMEOUT
#define FAILURE_TIMEOUT 64
#endif

/* Out of file descriptors: accept fails until one is freed, so don't spin. */
#ifndef ACCEPT_FAILURE_TIMEOUT
#define ACCEPT_FAILURE_TIMEOUT 20000
#endif

#ifndef MAX
#define MAX(x, y) ((x) > (y) ? (x) : (y))
#define MIN(x, y) ((x) < (y) ? (x) : (y))
#endif

#ifndef THREAD_STACK_SIZE
#ifdef PTHREAD_STACK_MIN
/* A DNS lookup on musl 1.2.4 and later needs about 16K of stack, on top of the copy buffer. */
#define THREAD_STACK_SIZE MAX(64*1024, PTHREAD_STACK_MIN)
#else
#define THREAD_STACK_SIZE 64*1024
#endif

#if defined(__APPLE__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 64*1024
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__sun__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 64*1024
#elif defined(__OpenBSD__) && defined(__clang__)
#undef THREAD_STACK_SIZE
#define THREAD_STACK_SIZE 32*1024
#endif
#endif

/* A client must finish logging in and sending its request within this time. */
#ifndef HANDSHAKE_TIMEOUT
#define HANDSHAKE_TIMEOUT 15
#endif
/* Default for -c: open connections from one address. */
#ifndef MAX_CONNECTIONS_PER_IP
#define MAX_CONNECTIONS_PER_IP 512
#endif
/* A TCP connection uses 2 descriptors, a UDP association up to 4. */
#define WANTED_FD_LIMIT 4096

static enum dest_policy dest_policy;
static int quiet, timeout, max_per_ip = MAX_CONNECTIONS_PER_IP;
static const char* auth_user;
static const char* auth_pass;
static sblist* auth_ips;
static pthread_rwlock_t auth_ips_lock = PTHREAD_RWLOCK_INITIALIZER;
static const struct server* server;
static union sockaddr_union bind_addr = {.v4.sin_family = AF_UNSPEC};

enum socksstate {
	SS_1_CONNECTED,
	SS_2_NEED_AUTH, /* skipped if NO_AUTH method supported */
	SS_3_AUTHED,
};

enum authmethod {
	AM_NO_AUTH = 0,
	AM_GSSAPI = 1,
	AM_USERNAME = 2,
	AM_INVALID = 0xFF
};

enum errorcode {
	EC_SUCCESS = 0,
	EC_GENERAL_FAILURE = 1,
	EC_NOT_ALLOWED = 2,
	EC_NET_UNREACHABLE = 3,
	EC_HOST_UNREACHABLE = 4,
	EC_CONN_REFUSED = 5,
	EC_TTL_EXPIRED = 6,
	EC_COMMAND_NOT_SUPPORTED = 7,
	EC_ADDRESSTYPE_NOT_SUPPORTED = 8,
};

struct thread {
	pthread_t pt;
	struct client client;
	volatile enum socksstate state;
	volatile int  done;
	int64_t deadline; /* for the handshake, in monotonic ms */
};

#ifndef CONFIG_LOG
#define CONFIG_LOG 1
#endif
#if CONFIG_LOG
/* one unbuffered write to stderr per line; needs no locking. */
#define dolog(...) do { if(!quiet) log_line(__VA_ARGS__); } while(0)
#else
static void dolog(const char* fmt, ...) { }
#endif

static int64_t now_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* For events an outsider can trigger at will: allows one log line per 10 seconds. */
static int log_allowed(volatile int64_t *last) {
	int64_t now = now_ms();
	if(*last && now - *last < 10000) return 0;
	*last = now;
	return 1;
}

static struct addrinfo* addr_choose(struct addrinfo* list, union sockaddr_union* bindaddr) {
	int af = SOCKADDR_UNION_AF(bindaddr);
	if(af == AF_UNSPEC) return list;
	struct addrinfo* p;
	for(p=list; p; p=p->ai_next)
		if(p->ai_family == af) return p;
	return list;
}

static int connect_socks_target(unsigned char *buf, size_t n, struct client *client) {
	if(n < 5) return -EC_GENERAL_FAILURE;
	if(buf[0] != 5) return -EC_GENERAL_FAILURE;
	if(buf[1] != 1) return -EC_COMMAND_NOT_SUPPORTED; /* we support only CONNECT method */
	if(buf[2] != 0) return -EC_GENERAL_FAILURE; /* malformed packet */

	int af = AF_INET;
	size_t minlen = 4 + 4 + 2, l;
	char namebuf[256];
	struct addrinfo* remote;

	switch(buf[3]) {
		case 4: /* ipv6 */
			af = AF_INET6;
			minlen = 4 + 2 + 16;
			/* fall through */
		case 1: /* ipv4 */
			if(n < minlen) return -EC_GENERAL_FAILURE;
			if(namebuf != inet_ntop(af, buf+4, namebuf, sizeof namebuf))
				return -EC_GENERAL_FAILURE; /* malformed or too long addr */
			break;
		case 3: /* dns name */
			l = buf[4];
			minlen = 4 + 2 + l + 1;
			if(n < 4 + 2 + l + 1) return -EC_GENERAL_FAILURE;
			memcpy(namebuf, buf+4+1, l);
			namebuf[l] = 0;
			break;
		default:
			return -EC_ADDRESSTYPE_NOT_SUPPORTED;
	}
	unsigned short port;
	port = (buf[minlen-2] << 8) | buf[minlen-1];
	/* With -D, DNS over TCP goes to the redirect resolver instead of the requested server. */
	union sockaddr_union dns_addr;
	const char *dns_via = port == 53 ? udp_dns_redirect(&dns_addr) : NULL;
	struct addrinfo dns_ai, *raddr;
	remote = NULL;
	if(dns_via) {
		memset(&dns_ai, 0, sizeof dns_ai);
		dns_ai.ai_family = SOCKADDR_UNION_AF(&dns_addr);
		dns_ai.ai_socktype = SOCK_STREAM;
		dns_ai.ai_addr = (struct sockaddr *)&dns_addr;
		dns_ai.ai_addrlen = SOCKADDR_UNION_LENGTH(&dns_addr);
		raddr = &dns_ai;
	} else {
		/* there's no suitable errorcode in rfc1928 for dns lookup failure */
		if(resolve(namebuf, port, &remote)) return -EC_GENERAL_FAILURE;
		raddr = addr_choose(remote, &bind_addr);
		/* Checked after the lookup, on the address that is then connected to, so a name
		   can't point the proxy at this machine or the LAN. */
		if(!destination_allowed(dest_policy, (union sockaddr_union *)raddr->ai_addr)) {
			char clean[256], peer[INET6_ADDRSTRLEN] = "?";
			log_name(clean, sizeof clean, namebuf);
			inet_ntop(SOCKADDR_UNION_AF(&client->addr), SOCKADDR_UNION_ADDRESS(&client->addr), peer, sizeof peer);
			dolog("client[%d] %s: connection to %s:%d refused (%s)\n", client->fd, peer, clean, port,
			      DEST_FLAG(dest_policy));
			freeaddrinfo(remote);
			return -EC_NOT_ALLOWED;
		}
	}
	int fd = socket(raddr->ai_family, SOCK_STREAM, 0);
	if(fd == -1) {
		eval_errno:
		if(fd != -1) close(fd);
		if(remote) freeaddrinfo(remote);
		switch(errno) {
			case ETIMEDOUT:
				return -EC_TTL_EXPIRED;
			case EPROTOTYPE:
			case EPROTONOSUPPORT:
			case EAFNOSUPPORT:
				return -EC_ADDRESSTYPE_NOT_SUPPORTED;
			case ECONNREFUSED:
				return -EC_CONN_REFUSED;
			case ENETDOWN:
			case ENETUNREACH:
				return -EC_NET_UNREACHABLE;
			case EHOSTUNREACH:
				return -EC_HOST_UNREACHABLE;
			case EBADF:
			default:
			perror("socket/connect");
			return -EC_GENERAL_FAILURE;
		}
	}
	if(SOCKADDR_UNION_AF(&bind_addr) == raddr->ai_family &&
	   bindtoip(fd, &bind_addr) == -1)
		goto eval_errno;
	if(connect(fd, raddr->ai_addr, raddr->ai_addrlen) == -1)
		goto eval_errno;

	if(remote) freeaddrinfo(remote);
	if(CONFIG_LOG) {
		char clientname[INET6_ADDRSTRLEN] = "?", clean[256];
		log_name(clean, sizeof clean, namebuf);
		af = SOCKADDR_UNION_AF(&client->addr);
		void *ipdata = SOCKADDR_UNION_ADDRESS(&client->addr);
		inet_ntop(af, ipdata, clientname, sizeof clientname);
		if(dns_via)
			dolog("client[%d] %s: connected to %s:%d, dns redirected to %s\n",
			      client->fd, clientname, clean, port, dns_via);
		else
			dolog("client[%d] %s: connected to %s:%d\n", client->fd, clientname, clean, port);
	}
	return fd;
}

static int is_authed(union sockaddr_union *client, union sockaddr_union *authedip) {
	int af = SOCKADDR_UNION_AF(authedip);
	if(af == SOCKADDR_UNION_AF(client)) {
		size_t cmpbytes = af == AF_INET ? 4 : 16;
		void *cmp1 = SOCKADDR_UNION_ADDRESS(client);
		void *cmp2 = SOCKADDR_UNION_ADDRESS(authedip);
		if(!memcmp(cmp1, cmp2, cmpbytes)) return 1;
	}
	return 0;
}

static int is_in_authed_list(union sockaddr_union *caddr) {
	size_t i;
	for(i=0;i<sblist_getsize(auth_ips);i++)
		if(is_authed(caddr, sblist_get(auth_ips, i)))
			return 1;
	return 0;
}

static void add_auth_ip(union sockaddr_union *caddr) {
	sblist_add(auth_ips, caddr);
}

static enum authmethod check_auth_method(unsigned char *buf, size_t n, struct client*client) {
	if(buf[0] != 5) return AM_INVALID;
	size_t idx = 1;
	if(idx >= n ) return AM_INVALID;
	int n_methods = buf[idx];
	idx++;
	while(idx < n && n_methods > 0) {
		if(buf[idx] == AM_NO_AUTH) {
			if(!auth_user) return AM_NO_AUTH;
			else if(auth_ips) {
				int authed = 0;
				if(pthread_rwlock_rdlock(&auth_ips_lock) == 0) {
					authed = is_in_authed_list(&client->addr);
					pthread_rwlock_unlock(&auth_ips_lock);
				}
				if(authed) return AM_NO_AUTH;
			}
		} else if(buf[idx] == AM_USERNAME) {
			if(auth_user) return AM_USERNAME;
		}
		idx++;
		n_methods--;
	}
	return AM_INVALID;
}

static void send_auth_response(int fd, int version, enum authmethod meth) {
	unsigned char buf[2];
	buf[0] = version;
	buf[1] = meth;
	write(fd, buf, 2);
}

static void send_error(int fd, enum errorcode ec) {
	/* position 4 contains ATYP, the address type, which is the same as used in the connect
	   request. we're lazy and return always IPV4 address type in errors. */
	char buf[10] = { 5, ec, 0, 1 /*AT_IPV4*/, 0,0,0,0, 0,0 };
	write(fd, buf, 10);
}

/* Once one side has finished sending, give up after this many seconds without data from the other,
   even without -t: a client that is gone for good looks the same as one that waits for a reply. */
#ifndef HALF_CLOSED_TIMEOUT
#define HALF_CLOSED_TIMEOUT 120
#endif

/* Pass data on as it arrives. The kernel would hold back a small packet until the one before it is
   acknowledged, which delays interactive traffic. Failure only costs speed. */
static void set_nodelay(int fd) {
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &(int){1}, sizeof(int));
}

/* In a bulk transfer, let the kernel join chunks into full packets again. Only when more data is
   already waiting to be read, so nothing is held back for data that may not come. */
static int more_flag(int fd, int buffer_full) {
#ifdef MSG_MORE
	int waiting = 0;
	if(buffer_full && !ioctl(fd, FIONREAD, &waiting) && waiting > 0) return MSG_MORE;
#endif
	(void)fd; (void)buffer_full;
	return 0;
}

/* noinline: keeps the copy buffer off the stack while the handshake does DNS lookups. */
static void __attribute__((noinline)) copyloop(int fd1, int fd2) {
	struct pollfd fds[2] = {
		[0] = {.fd = fd1, .events = POLLIN},
		[1] = {.fd = fd2, .events = POLLIN},
	};
	int idle = timeout;

	set_nodelay(fd1);
	set_nodelay(fd2);

	while(1) {
		switch(poll(fds, 2, idle ? idle*1000 : -1)) {
			case 0:
				return;
			case -1:
				if(errno == EINTR || errno == EAGAIN) continue;
				else perror("poll");
				return;
		}
		/* poll() reports POLLERR, POLLHUP, and POLLNVAL even when
		   they were not requested. drain any readable side first: a
		   TCP FIN can arrive together with buffered data. */
		if(!(fds[0].revents & POLLIN) && !(fds[1].revents & POLLIN))
			return;
		int in = !(fds[0].revents & POLLIN);
		int infd = fds[in].fd, outfd = fds[!in].fd;
		/* since the biggest stack consumer in the entire code is
		   libc's getaddrinfo(), we can safely use at least half the
		   available stacksize to improve throughput. */
		char buf[MIN(16*1024, THREAD_STACK_SIZE/2)];
		ssize_t sent = 0, n = read(infd, buf, sizeof buf);
		if(n < 0) return;
		if(n == 0) {
			/* This side is done sending. Pass that on, and keep going until the other side is
			   done too: its reply may still be on the way. */
			fds[in].events = 0;
			if(!fds[!in].events || shutdown(outfd, SHUT_WR)) return;
			if(!idle || idle > HALF_CLOSED_TIMEOUT) idle = HALF_CLOSED_TIMEOUT;
			continue;
		}
		int flags = more_flag(infd, n == sizeof buf);
		while(sent < n) {
			ssize_t m = send(outfd, buf+sent, n-sent, flags);
			if(m < 0) {
				if(errno == EINTR)
					continue;
				return;
			}
			sent += m;
		}
	}
}

static enum errorcode check_credentials(unsigned char* buf, size_t n) {
	if(n < 5) return EC_GENERAL_FAILURE;
	if(buf[0] != 1) return EC_GENERAL_FAILURE;
	unsigned ulen, plen;
	ulen=buf[1];
	if(n < 2 + ulen + 2) return EC_GENERAL_FAILURE;
	plen=buf[2+ulen];
	if(n < 2 + ulen + 1 + plen) return EC_GENERAL_FAILURE;
	char user[256], pass[256];
	memcpy(user, buf+2, ulen);
	memcpy(pass, buf+2+ulen+1, plen);
	user[ulen] = 0;
	pass[plen] = 0;
	if(!strcmp(user, auth_user) && !strcmp(pass, auth_pass)) return EC_SUCCESS;
	return EC_NOT_ALLOWED;
}

static int recv_exact(struct thread *t, unsigned char *buf, size_t n) {
	int fd = t->client.fd;
	while(n) {
		/* One deadline for the whole handshake, so sending a byte now and then doesn't extend it. */
		int64_t remaining = t->deadline - now_ms();
		if(remaining <= 0) return -1;
		struct pollfd p = {.fd = fd, .events = POLLIN};
		int ready = poll(&p, 1, remaining);
		if(ready < 0 && errno == EINTR) continue;
		if(ready <= 0) return -1;
		ssize_t got = recv(fd, buf, n, 0);
		if(got < 0 && errno == EINTR) continue;
		if(got <= 0) return -1;
		buf += got;
		n -= got;
	}
	return 0;
}

/* TCP can split or combine SOCKS messages; leave application payload unread. */
static ssize_t recv_handshake(struct thread *t, unsigned char *buf) {
	size_t n = t->state == SS_3_AUTHED ? 4 : 2;
	if(recv_exact(t, buf, n)) return -1;
	if(t->state == SS_1_CONNECTED) {
		if(recv_exact(t, buf+n, buf[1])) return -1;
		return n + buf[1];
	}
	if(t->state == SS_2_NEED_AUTH) {
		if(recv_exact(t, buf+n, buf[1]+1)) return -1;
		n += buf[1]+1;
		if(recv_exact(t, buf+n, buf[n-1])) return -1;
		return n + buf[n-1];
	}
	size_t tail;
	switch(buf[3]) {
		case 1: tail = 6; break;
		case 4: tail = 18; break;
		case 3:
			if(recv_exact(t, buf+n, 1)) return -1;
			tail = buf[n++] + 2;
			break;
		default: return n;
	}
	if(recv_exact(t, buf+n, tail)) return -1;
	return n + tail;
}

static int handshake(struct thread *t) {
	unsigned char buf[1024];
	ssize_t n;
	int ret;
	enum authmethod am;
	t->state = SS_1_CONNECTED;
	t->deadline = now_ms() + HANDSHAKE_TIMEOUT * 1000;
	while((n = recv_handshake(t, buf)) > 0) {
		switch(t->state) {
			case SS_1_CONNECTED:
				am = check_auth_method(buf, n, &t->client);
				if(am == AM_NO_AUTH) t->state = SS_3_AUTHED;
				else if (am == AM_USERNAME) t->state = SS_2_NEED_AUTH;
				send_auth_response(t->client.fd, 5, am);
				if(am == AM_INVALID) return -1;
				break;
			case SS_2_NEED_AUTH:
				ret = check_credentials(buf, n);
				if(ret != EC_SUCCESS) {
					static volatile int64_t last;
					char peer[INET6_ADDRSTRLEN] = "?";
					inet_ntop(SOCKADDR_UNION_AF(&t->client.addr), SOCKADDR_UNION_ADDRESS(&t->client.addr), peer, sizeof peer);
					if(log_allowed(&last)) dolog("client[%d] %s: login failed\n", t->client.fd, peer);
					sleep(1); /* slows down password guessing */
				}
				send_auth_response(t->client.fd, 1, ret);
				if(ret != EC_SUCCESS)
					return -1;
				t->state = SS_3_AUTHED;
				if(auth_ips && !pthread_rwlock_wrlock(&auth_ips_lock)) {
					if(!is_in_authed_list(&t->client.addr))
						add_auth_ip(&t->client.addr);
					pthread_rwlock_unlock(&auth_ips_lock);
				}
				break;
			case SS_3_AUTHED:
				if(n >= 4 && buf[1] == 3) {
					ret = udp_associate(&t->client, buf, n, &bind_addr, timeout);
					if(ret) send_error(t->client.fd, ret);
					return -1;
				}
				ret = connect_socks_target(buf, n, &t->client);
				if(ret < 0) {
					send_error(t->client.fd, ret*-1);
					return -1;
				}
				send_error(t->client.fd, EC_SUCCESS);
				return ret;
		}
	}
	return -1;
}

static void* clientthread(void *data) {
	struct thread *t = data;
	int remotefd = handshake(t);
	if(remotefd != -1) {
		copyloop(t->client.fd, remotefd);
		close(remotefd);
	}
	close(t->client.fd);
	t->done = 1;
	return 0;
}

static void collect(sblist *threads) {
	size_t i;
	for(i=0;i<sblist_getsize(threads);) {
		struct thread* thread = *((struct thread**)sblist_get(threads, i));
		if(thread->done) {
			pthread_join(thread->pt, 0);
			sblist_delete(threads, i);
			free(thread);
		} else
			i++;
	}
}

/* Counts every open connection, logged in or not, so it also protects a proxy without a password. */
static int too_many_connections(sblist *threads, union sockaddr_union *addr) {
	size_t i, open = 0;
	if(!max_per_ip) return 0;
	for(i=0;i<sblist_getsize(threads);i++) {
		struct thread* thread = *((struct thread**)sblist_get(threads, i));
		if(!thread->done && is_authed(addr, &thread->client.addr) && ++open >= max_per_ip)
			return 1;
	}
	return 0;
}

static int usage(void) {
	dprintf(2,
		"MicroSocks SOCKS5 Server\n"
		"------------------------\n"
		"usage: microsocks -1 -L -N -q -c max -t timeout -i listenip -p port -U min-max -D resolver -u user -P pass -b bindaddr -w ips\n"
		"-U min-max limits client-facing UDP relay ports (default: ephemeral).\n"
		"-D resolver sends DNS that goes through the proxy (UDP and TCP to port 53) to this\n"
		"   resolver instead of the server the client asked, e.g. -D 192.168.1.1 or -D [::1]:53.\n"
		"   UDP answers are labeled with the server the client asked, so clients accept them.\n"
		"-c max limits open connections per client ip (default: 512, 0: no limit).\n"
		"-L refuses connections to this machine: loopback and all of its own addresses, also\n"
		"   when a hostname resolves to one. everything else, the LAN included, is allowed.\n"
		"-N only connects to public internet addresses. refuses this machine, private and\n"
		"   directly attached networks. stricter than -L and wins if both are given.\n"
		"   with both options the -D resolver stays reachable.\n"
		"all arguments are optional.\n"
		"by default listenip is 0.0.0.0 and port 1080.\n\n"
		"-q disables logging.\n"
		"-b specifies which ip outgoing connections are bound to\n"
		"-t timeout is specified in seconds, default 0.\n"
		"   if timeout is set to 0, block until the OS signals activity.\n"
		"-w allows to specify a comma-separated whitelist of ip addresses,\n"
		"   that may use the proxy without user/pass authentication.\n"
		"   e.g. -w 127.0.0.1,192.168.1.1,::1 or just -w 10.0.0.1\n"
		"   to allow access ONLY to those ips, choose impossible to guess user/pw combo.\n"
		"-1 activates auth_once mode: once a specific ip address\n"
		"   authed successfully with user/pass, it is added to a whitelist\n"
		"   and may use the proxy without auth.\n"
		"   this is handy for programs like firefox that don't support\n"
		"   user/pass auth. for it to work you'd basically make one connection\n"
		"   with another program that supports it, and then you can use firefox too.\n"
	);
	return 1;
}

/* prevent username and password from showing up in top. */
static void zero_arg(char *s) {
	size_t i, l = strlen(s);
	for(i=0;i<l;i++) s[i] = 0;
}

int main(int argc, char** argv) {
	int ch;
	const char *listenip = "0.0.0.0";
	char *p, *q;
	unsigned port = 1080;
	while((ch = getopt(argc, argv, ":1LNqb:c:t:i:p:U:D:u:P:w:")) != -1) {
		switch(ch) {
			case 'w': /* fall-through */
			case '1':
				if(!auth_ips)
					auth_ips = sblist_new(sizeof(union sockaddr_union), 8);
				if(ch == '1') break;
				p = optarg;
				while(1) {
					union sockaddr_union ca;
					if((q = strchr(p, ','))) *q = 0;
					if(resolve_sa(p, 0, &ca)) {
						dprintf(2, "error: failed to resolve %s\n", p);
						return 1;
					}
					add_auth_ip(&ca);
					if(q) *(q++) = ',', p = q;
					else break;
				}
				break;
			case 'q':
				quiet = 1;
				udp_set_quiet(1);
				break;
			case 'L':
			case 'N':
				if(ch == 'N') dest_policy = DEST_PUBLIC;
				else if(dest_policy == DEST_ANY) dest_policy = DEST_NOT_LOCAL;
				udp_set_dest_policy(dest_policy);
				break;
			case 'U':
				if(udp_set_port_range(optarg)) {
					dprintf(2, "error: expected -U min-max with 1 <= min <= max <= 65535\n");
					return 1;
				}
				break;
			case 'D':
				if(udp_set_dns_redirect(optarg)) {
					dprintf(2, "error: expected -D with an IP address and optional port, "
					           "e.g. 192.168.1.1, 192.168.1.1:53 or [::1]:53\n");
					return 1;
				}
				break;
			case 'c': {
				char *end;
				long max = strtol(optarg, &end, 10);
				if(end == optarg || *end || max < 0 || max > 1000000) {
					dprintf(2, "error: expected -c with a number of connections, 0 for no limit\n");
					return 1;
				}
				max_per_ip = max;
				break;
			}
			case 't':
				timeout = atoi(optarg);
				break;
			case 'b':
				resolve_sa(optarg, 0, &bind_addr);
				break;
			case 'u':
				auth_user = strdup(optarg);
				zero_arg(optarg);
				break;
			case 'P':
				auth_pass = strdup(optarg);
				zero_arg(optarg);
				break;
			case 'i':
				listenip = optarg;
				break;
			case 'p':
				port = atoi(optarg);
				break;
			case ':':
				dprintf(2, "error: option -%c requires an operand\n", optopt);
				/* fall through */
			case '?':
				return usage();
		}
	}
	if((auth_user && !auth_pass) || (!auth_user && auth_pass)) {
		dprintf(2, "error: user and pass must be used together\n");
		return 1;
	}
	if(auth_ips && !auth_pass) {
		dprintf(2, "error: -1/-w options must be used together with user/pass\n");
		return 1;
	}
	signal(SIGPIPE, SIG_IGN);
	/* The usual limit of 1024 descriptors would let one address use them all up. */
	struct rlimit nofile;
	if(!getrlimit(RLIMIT_NOFILE, &nofile) && nofile.rlim_cur != RLIM_INFINITY && nofile.rlim_cur < WANTED_FD_LIMIT) {
		nofile.rlim_cur = nofile.rlim_max == RLIM_INFINITY || nofile.rlim_max > WANTED_FD_LIMIT
		                  ? WANTED_FD_LIMIT : nofile.rlim_max;
		setrlimit(RLIMIT_NOFILE, &nofile);
	}
	struct server s;
	sblist *threads = sblist_new(sizeof (struct thread*), 8);
	if(server_setup(&s, listenip, port)) {
		perror("server_setup");
		return 1;
	}
	server = &s;

	while(1) {
		collect(threads);
		struct client c;
		struct thread *curr = malloc(sizeof (struct thread));
		if(!curr) goto oom;
		curr->done = 0;
		curr->state = SS_1_CONNECTED;
		if(server_waitclient(&s, &c)) {
			static volatile int64_t last;
			if(log_allowed(&last)) dolog("failed to accept connection: %s\n", strerror(errno));
			free(curr);
			usleep(ACCEPT_FAILURE_TIMEOUT);
			continue;
		}
		curr->client = c;
		if(too_many_connections(threads, &c.addr)) {
			static volatile int64_t last;
			char peer[INET6_ADDRSTRLEN] = "?";
			inet_ntop(SOCKADDR_UNION_AF(&c.addr), SOCKADDR_UNION_ADDRESS(&c.addr), peer, sizeof peer);
			if(log_allowed(&last)) dolog("rejecting %s: already has %d connections open (-c)\n", peer, max_per_ip);
			close(c.fd);
			free(curr);
			continue;
		}
		if(!sblist_add(threads, &curr)) {
			close(curr->client.fd);
			free(curr);
			oom:
			dolog("rejecting connection due to OOM\n");
			usleep(FAILURE_TIMEOUT); /* prevent 100% CPU usage in OOM situation */
			continue;
		}
		pthread_attr_t *a = 0, attr;
		if(pthread_attr_init(&attr) == 0) {
			a = &attr;
			pthread_attr_setstacksize(a, THREAD_STACK_SIZE);
		}
		if(pthread_create(&curr->pt, a, clientthread, curr) != 0) {
			sblist_delete(threads, sblist_getsize(threads)-1);
			close(curr->client.fd);
			free(curr);
			dolog("pthread_create failed. OOM?\n");
			usleep(FAILURE_TIMEOUT);
		}
		if(a) pthread_attr_destroy(&attr);
	}
}
