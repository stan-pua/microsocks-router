#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "udp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Bound per-association memory, even when a client sends to many destinations. */
#define UDP_TARGETS 256
#define UDP_BUFFER_SIZE 65536
#define UDP_HEADER_SIZE 22
#define UDP_BATCH 16
#define UDP_BATCH_MAX_SIZE 4096
#ifdef __linux__
#define UDP_REPLY_BATCH 4
#define UDP_REPLY_SLOT 1536
#endif
/* Log at most this many destinations per association, so a chatty client can't flood the log.
   Tailscale can probe dozens of relay servers before it talks to a peer. */
#define UDP_LOGGED_TARGETS 64
#define UDP_LOGGED_REFUSED 16

#ifndef CONFIG_LOG
#define CONFIG_LOG 1
#endif
static int udp_quiet;
#define udplog(...) do { if(CONFIG_LOG && !udp_quiet) log_line(__VA_ARGS__); } while(0)

void udp_set_quiet(int quiet) {
	udp_quiet = quiet;
}

/* -N */
static enum dest_policy dest_policy;

void udp_set_dest_policy(enum dest_policy policy) {
	dest_policy = policy;
}

struct udp_target {
	union sockaddr_union addr;
	uint64_t used;
};

/* With -D, a DNS query sent to the redirect resolver, so its answer can be labeled with the
   server the client asked. Keyed by the DNS transaction id. */
#define DNS_PENDING 64
struct dns_query {
	union sockaddr_union original;
	uint64_t used; /* 0 = free slot */
	unsigned short id;
};

struct udp_session {
	struct pollfd fds[4]; /* TCP control, client relay, IPv4 and IPv6 egress. */
	union sockaddr_union client;
	struct udp_target targets[UDP_TARGETS];
	uint64_t sequence;
	struct dns_query dns[DNS_PENDING];
	union sockaddr_union dns_last; /* fallback label for an answer whose id is unknown */
	int dns_have_last;
	unsigned char buffer[UDP_BUFFER_SIZE];
	int relay_family;
	int client_connected;
	int client_fd;
	char client_name[INET6_ADDRSTRLEN];
	unsigned logged_targets, logged_refused;
	uint64_t packets_out, bytes_out, packets_back, bytes_back;
#ifdef __linux__
	struct mmsghdr replies[UDP_REPLY_BATCH];
	struct iovec reply_iov[UDP_REPLY_BATCH][2];
	unsigned char reply_data[UDP_REPLY_BATCH][UDP_REPLY_SLOT];
	unsigned reply_count, reply_sent;
	int reply_blocked;
#endif
};

static void normalize_address(union sockaddr_union *addr) {
	if(SOCKADDR_UNION_AF(addr) == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&addr->v6.sin6_addr)) {
		struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = addr->v6.sin6_port};
		memcpy(&v4.sin_addr, &addr->v6.sin6_addr.s6_addr[12], 4);
		memset(addr, 0, sizeof *addr);
		addr->v4 = v4;
	}
}

static int same_ip(const union sockaddr_union *a, const union sockaddr_union *b) {
	int af = SOCKADDR_UNION_AF(a);
	if(af != SOCKADDR_UNION_AF(b)) return 0;
	if(af == AF_INET) return a->v4.sin_addr.s_addr == b->v4.sin_addr.s_addr;
	return af == AF_INET6 && a->v6.sin6_scope_id == b->v6.sin6_scope_id &&
	       !memcmp(&a->v6.sin6_addr, &b->v6.sin6_addr, sizeof a->v6.sin6_addr);
}

static int same_endpoint(const union sockaddr_union *a, const union sockaddr_union *b) {
	return same_ip(a, b) && SOCKADDR_UNION_PORT(a) == SOCKADDR_UNION_PORT(b);
}

static void format_ip(const union sockaddr_union *addr, char *buf, size_t size) {
	if(!inet_ntop(SOCKADDR_UNION_AF(addr), SOCKADDR_UNION_ADDRESS(addr), buf, size))
		snprintf(buf, size, "?");
}

static void format_endpoint(const union sockaddr_union *addr, char *buf, size_t size) {
	char ip[INET6_ADDRSTRLEN];
	format_ip(addr, ip, sizeof ip);
	unsigned port = ntohs(SOCKADDR_UNION_PORT(addr));
	if(SOCKADDR_UNION_AF(addr) == AF_INET6) snprintf(buf, size, "[%s]:%u", ip, port);
	else snprintf(buf, size, "%s:%u", ip, port);
}

static void set_port(union sockaddr_union *addr, unsigned short port) {
	if(SOCKADDR_UNION_AF(addr) == AF_INET) addr->v4.sin_port = port;
	else addr->v6.sin6_port = port;
}

/* Parses ATYP, address and port without reading beyond a datagram or request. */
static size_t parse_address(const unsigned char *buf, size_t n,
                           union sockaddr_union *addr, char *name) {
	if(!n) return 0;
	memset(addr, 0, sizeof *addr);
	size_t len;
	switch(buf[0]) {
		case 1:
			len = 7;
			if(n < len) return 0;
			addr->v4.sin_family = AF_INET;
			memcpy(&addr->v4.sin_addr, buf+1, 4);
			memcpy(&addr->v4.sin_port, buf+5, 2);
			break;
		case 4:
			len = 19;
			if(n < len) return 0;
			addr->v6.sin6_family = AF_INET6;
			memcpy(&addr->v6.sin6_addr, buf+1, 16);
			memcpy(&addr->v6.sin6_port, buf+17, 2);
			normalize_address(addr);
			break;
		case 3:
			if(n < 2 || !buf[1]) return 0;
			len = 4 + buf[1];
			if(n < len || memchr(buf+2, 0, buf[1])) return 0;
			memcpy(name, buf+2, buf[1]);
			name[buf[1]] = 0;
			/* Keep the port in network order for the domain-name case too. */
			memcpy(&addr->v4.sin_port, buf+len-2, 2);
			break;
		default:
			return 0;
	}
	return len;
}

static size_t pack_address(unsigned char *buf, const union sockaddr_union *addr) {
	if(SOCKADDR_UNION_AF(addr) == AF_INET) {
		buf[0] = 1;
		memcpy(buf+1, &addr->v4.sin_addr, 4);
		memcpy(buf+5, &addr->v4.sin_port, 2);
		return 7;
	}
	buf[0] = 4;
	memcpy(buf+1, &addr->v6.sin6_addr, 16);
	memcpy(buf+17, &addr->v6.sin6_port, 2);
	return 19;
}

static unsigned relay_min, relay_max;

int udp_set_port_range(const char *range) {
	char *end;
	if(!*range || range[strspn(range, "0123456789-")]) return -1;
	long first = strtol(range, &end, 10);
	if(first < 1 || first > 65535 || *end != '-') return -1;
	long last = strtol(end+1, &end, 10);
	if(last < first || last > 65535 || *end) return -1;
	relay_min = first;
	relay_max = last;
	return 0;
}

/* -D: DNS sent through the proxy (destination port 53) goes to this resolver instead. */
static union sockaddr_union dns_redirect;
static int dns_redirect_set;
static char dns_redirect_name[INET6_ADDRSTRLEN + 8];

/* Accepts 192.168.1.1, 192.168.1.1:53, ::1, [::1] and [::1]:53. The port defaults to 53. */
int udp_set_dns_redirect(const char *spec) {
	char host[INET6_ADDRSTRLEN];
	const char *port_text = NULL;
	size_t len;
	if(spec[0] == '[') {
		const char *close = strchr(spec, ']');
		if(!close || close == spec+1) return -1;
		len = close - spec - 1;
		if(close[1] == ':') port_text = close + 2;
		else if(close[1]) return -1;
		spec++;
	} else {
		const char *colon = strchr(spec, ':');
		if(colon && !strchr(colon+1, ':')) { /* one colon: IPv4 with a port */
			len = colon - spec;
			port_text = colon + 1;
		} else {
			len = strlen(spec); /* no colon, or a bare IPv6 address */
		}
	}
	if(!len || len >= sizeof host) return -1;
	memcpy(host, spec, len);
	host[len] = 0;
	long port = 53;
	if(port_text) {
		char *end;
		if(!*port_text || port_text[strspn(port_text, "0123456789")]) return -1;
		port = strtol(port_text, &end, 10);
		if(port < 1 || port > 65535) return -1;
	}
	union sockaddr_union addr;
	memset(&addr, 0, sizeof addr);
	if(inet_pton(AF_INET, host, &addr.v4.sin_addr) == 1) {
		addr.v4.sin_family = AF_INET;
		addr.v4.sin_port = htons(port);
	} else if(inet_pton(AF_INET6, host, &addr.v6.sin6_addr) == 1) {
		addr.v6.sin6_family = AF_INET6;
		addr.v6.sin6_port = htons(port);
	} else {
		return -1;
	}
	normalize_address(&addr);
	dns_redirect = addr;
	dns_redirect_set = 1;
	format_endpoint(&dns_redirect, dns_redirect_name, sizeof dns_redirect_name);
	return 0;
}

const char *udp_dns_redirect(union sockaddr_union *addr) {
	if(!dns_redirect_set) return NULL;
	if(addr) *addr = dns_redirect;
	return dns_redirect_name;
}

static void dns_remember(struct udp_session *s, const unsigned char *msg, size_t n,
                         const union sockaddr_union *original) {
	s->dns_last = *original;
	s->dns_have_last = 1;
	if(n < 2) return;
	unsigned short id = msg[0] << 8 | msg[1];
	size_t i, slot = DNS_PENDING;
	for(i=0; i<DNS_PENDING; i++)  /* a retry reuses its id: update that entry */
		if(s->dns[i].used && s->dns[i].id == id) { slot = i; break; }
	if(slot == DNS_PENDING) {
		slot = 0;
		for(i=0; i<DNS_PENDING; i++) {
			if(!s->dns[i].used) { slot = i; break; }
			if(s->dns[i].used < s->dns[slot].used) slot = i;
		}
	}
	s->dns[slot] = (struct dns_query){.original = *original, .used = ++s->sequence, .id = id};
}

/* Which server the client sent this answer's query to. */
static int dns_original(struct udp_session *s, const unsigned char *msg, size_t n,
                        union sockaddr_union *original) {
	if(n >= 2) {
		unsigned short id = msg[0] << 8 | msg[1];
		for(size_t i=0; i<DNS_PENDING; i++) {
			if(s->dns[i].used && s->dns[i].id == id) {
				*original = s->dns[i].original;
				s->dns[i].used = 0;
				return 1;
			}
		}
	}
	if(!s->dns_have_last) return 0;
	*original = s->dns_last;
	return 1;
}

static int bind_relay(int fd, union sockaddr_union *addr) {
	if(!relay_min) {
		set_port(addr, 0);
		return bindtoip(fd, addr);
	}
	unsigned count = relay_max - relay_min + 1;
	struct timespec now = {0};
	clock_gettime(CLOCK_MONOTONIC, &now);
	unsigned seed = now.tv_nsec ^ fd;
	unsigned start = rand_r(&seed) % count;
	for(unsigned i=0; i<count; i++) {
		set_port(addr, htons(relay_min + (start+i) % count));
		if(!bindtoip(fd, addr)) return 0;
		if(errno != EADDRINUSE) break;
	}
	return -1;
}

static int udp_socket(union sockaddr_union *addr, int relay) {
	int af = SOCKADDR_UNION_AF(addr);
	int fd = socket(af, SOCK_DGRAM, 0);
	if(fd < 0) return -1;
	/* Separate egress sockets keep mapped addresses out of reply matching. */
	int yes = 1;
	if((af == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes)) ||
	   (relay ? bind_relay(fd, addr) : bindtoip(fd, addr)) ||
	   fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
		int saved = errno; /* the caller reports why */
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

static int egress_socket(struct udp_session *s, int af, const union sockaddr_union *bindaddr) {
	int bindaf = SOCKADDR_UNION_AF(bindaddr);
	if(bindaf != AF_UNSPEC && bindaf != af) return -1;
	int index = af == AF_INET ? 2 : 3;
	if(s->fds[index].fd == -1) {
		union sockaddr_union addr = {0};
		if(bindaf == af) addr = *bindaddr;
		else SOCKADDR_UNION_AF(&addr) = af;
		set_port(&addr, 0);
		s->fds[index].fd = udp_socket(&addr, 0);
#ifdef __linux__
		/* Replies can queue while the client-facing socket is backpressured. */
		if(s->fds[index].fd >= 0) {
			int receive_buffer;
			socklen_t length = sizeof receive_buffer;
			if(getsockopt(s->fds[index].fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, &length) == 0 &&
			   receive_buffer < 256 * 1024) {
				receive_buffer = 256 * 1024;
				setsockopt(s->fds[index].fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof receive_buffer);
			}
		}
#endif
	}
	return s->fds[index].fd;
}

/* Returns 1 when the destination was not in the table yet. */
static int remember_target(struct udp_session *s, const union sockaddr_union *addr) {
	size_t i, oldest = 0;
	int fresh = 1;
	for(i=0; i<UDP_TARGETS; i++) {
		if(!s->targets[i].used) {
			oldest = i;
			break;
		}
		if(same_endpoint(addr, &s->targets[i].addr)) {
			oldest = i;
			fresh = 0;
			break;
		}
		if(s->targets[i].used < s->targets[oldest].used) oldest = i;
	}
	s->targets[oldest].addr = *addr;
	s->targets[oldest].used = ++s->sequence;
	return fresh;
}

static void log_target(struct udp_session *s, const union sockaddr_union *target, const char *name,
                       int redirected) {
	if(s->logged_targets > UDP_LOGGED_TARGETS) return;
	if(s->logged_targets++ == UDP_LOGGED_TARGETS) {
		udplog("client[%d] %s: udp to more than %d destinations, not logging the rest\n",
		       s->client_fd, s->client_name, UDP_LOGGED_TARGETS);
		return;
	}
	char dest[INET6_ADDRSTRLEN + 8];
	format_endpoint(target, dest, sizeof dest);
	const char *via = redirected ? ", dns redirected to " : "";
	const char *to = redirected ? dns_redirect_name : "";
	if(name) {
		char clean[256];
		log_name(clean, sizeof clean, name);
		udplog("client[%d] %s: udp to %s (%s)%s%s\n", s->client_fd, s->client_name, clean, dest, via, to);
	}
	else udplog("client[%d] %s: udp to %s%s%s\n", s->client_fd, s->client_name, dest, via, to);
}

static void log_refused(struct udp_session *s, const union sockaddr_union *target) {
	if(s->logged_refused >= UDP_LOGGED_REFUSED) return;
	s->logged_refused++;
	char dest[INET6_ADDRSTRLEN + 8];
	format_endpoint(target, dest, sizeof dest);
	udplog("client[%d] %s: udp to %s refused (%s)\n", s->client_fd, s->client_name, dest,
	       DEST_FLAG(dest_policy));
}

static int known_target(struct udp_session *s, const union sockaddr_union *addr) {
	size_t i;
	for(i=0; i<UDP_TARGETS; i++) {
		if(s->targets[i].used && same_endpoint(addr, &s->targets[i].addr)) {
			s->targets[i].used = ++s->sequence;
			return 1;
		}
	}
	return 0;
}

static ssize_t receive_packet(int fd, unsigned char *buf, size_t size, union sockaddr_union *addr) {
	struct iovec iov = {.iov_base = buf, .iov_len = size};
	struct msghdr msg = {
		.msg_name = addr, .msg_namelen = sizeof *addr,
		.msg_iov = &iov, .msg_iovlen = 1,
	};
	memset(addr, 0, sizeof *addr);
	ssize_t n = recvmsg(fd, &msg, 0);
	if(n < 0 || (msg.msg_flags & MSG_TRUNC)) return -1;
	normalize_address(addr);
	return n;
}

static int send_target(struct udp_session *s, union sockaddr_union *target, const char *name,
                       const unsigned char *buf, size_t n, const union sockaddr_union *bindaddr) {
	if(!SOCKADDR_UNION_PORT(target)) return 0;
	/* With -D, DNS goes to the redirect resolver; the answer is labeled with the original server. */
	int redirected = dns_redirect_set && (ntohs(SOCKADDR_UNION_PORT(target)) == 53 ||
	                                      same_endpoint(target, &dns_redirect));
	union sockaddr_union *dest = redirected ? &dns_redirect : target;
	/* Checked once per destination: a refused one never enters the table. */
	if(dest_policy && !redirected && !known_target(s, target) && !destination_allowed(dest_policy, target)) {
		log_refused(s, target);
		return 0;
	}
	int fd = egress_socket(s, SOCKADDR_UNION_AF(dest), bindaddr);
	if(fd < 0) return 0;
	if(sendto(fd, buf, n, 0, (struct sockaddr *)dest, SOCKADDR_UNION_LENGTH(dest)) != (ssize_t)n)
		return 0;
	if(redirected) dns_remember(s, buf, n, target);
	if(remember_target(s, dest)) log_target(s, target, name, redirected);
	s->packets_out++;
	s->bytes_out += n;
	return 1;
}

/* Positive means activity, 2 also yields to TCP control, -1 ends the batch. */
static int relay_request(struct udp_session *s, const union sockaddr_union *bindaddr) {
	union sockaddr_union source, target;
	ssize_t n = receive_packet(s->fds[1].fd, s->buffer, UDP_BUFFER_SIZE, &source);
	if(n < 0) return -1;
	if(n < 4 || !same_ip(&source, &s->client)) return 0;
	if(SOCKADDR_UNION_PORT(&s->client) && !same_endpoint(&source, &s->client)) return 0;
	/* RFC 1928 permits dropping fragments instead of implementing reassembly. */
	if(s->buffer[0] || s->buffer[1] || s->buffer[2]) return 0;
	char name[256];
	size_t len = parse_address(s->buffer+3, n-3, &target, name);
	if(!len) return 0;
	size_t header = 3 + len;
	int sent = 0;
	if(SOCKADDR_UNION_AF(&target) == AF_UNSPEC) {
		struct addrinfo hints = {.ai_family = SOCKADDR_UNION_AF(bindaddr), .ai_socktype = SOCK_DGRAM};
		struct addrinfo *list, *p;
		char port[8];
		snprintf(port, sizeof port, "%u", ntohs(target.v4.sin_port));
		if(getaddrinfo(name, port, &hints, &list)) return -1;
		for(p=list; p && !sent; p=p->ai_next) {
			if((p->ai_family != AF_INET && p->ai_family != AF_INET6) || p->ai_addrlen > sizeof target)
				continue;
			memset(&target, 0, sizeof target);
			memcpy(&target, p->ai_addr, p->ai_addrlen);
			normalize_address(&target);
			sent = send_target(s, &target, name, s->buffer+header, n-header, bindaddr);
		}
		freeaddrinfo(list);
	} else {
		sent = send_target(s, &target, NULL, s->buffer+header, n-header, bindaddr);
	}
	/* Learn the NAT-translated source port only from a valid, forwarded packet. */
	if(sent && !SOCKADDR_UNION_PORT(&s->client)) set_port(&s->client, SOCKADDR_UNION_PORT(&source));
	/* The pinned client never changes; cache its route in the UDP socket. */
	if(sent && !s->client_connected)
		s->client_connected = !connect(s->fds[1].fd, (struct sockaddr *)&s->client,
		                              SOCKADDR_UNION_LENGTH(&s->client));
	/* Yield after a potentially blocking lookup or a large datagram. */
	if(s->buffer[3] == 3 || n > UDP_BATCH_MAX_SIZE) return sent ? 2 : -1;
	return sent;
}

#ifdef __linux__
static int flush_replies(struct udp_session *s) {
	unsigned sent = s->reply_sent;
	int active = 0;
	while(sent < s->reply_count) {
		int n = sendmmsg(s->fds[1].fd, s->replies+sent, s->reply_count-sent, MSG_DONTWAIT);
		if(n < 0 && errno == ENOSYS) {
			/* Older Linux kernels still work through the scalar send path. */
			n = sendmsg(s->fds[1].fd, &s->replies[sent].msg_hdr, MSG_DONTWAIT) < 0 ? -1 : 1;
		}
		if(n < 0 && errno == EINTR) continue;
		if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			/* Preserve the unsent suffix until poll says the socket is writable. */
			s->reply_sent = sent;
			s->reply_blocked = 1;
			return active;
		}
		if(n > 0) {
			sent += n;
			active = 1;
		} else {
			/* A permanent error must not strand subsequent valid datagrams. */
			sent++;
		}
	}
	s->reply_count = s->reply_sent = 0;
	s->reply_blocked = 0;
	return active;
}
#endif

static int relay_response(struct udp_session *s, int fd) {
#ifdef __linux__
	if(s->reply_blocked || s->reply_count == UDP_REPLY_BATCH) return 2;
#endif
	union sockaddr_union source;
	ssize_t n = receive_packet(fd, s->buffer, sizeof s->buffer, &source);
	if(n < 0) return -1;
	if(!SOCKADDR_UNION_PORT(&s->client) || !known_target(s, &source)) return 0;
	/* An answer from the -D resolver is labeled with the server the client asked. */
	union sockaddr_union original;
	const union sockaddr_union *label = &source;
	if(dns_redirect_set && same_endpoint(&source, &dns_redirect) && dns_original(s, s->buffer, n, &original))
		label = &original;
	unsigned char reply[UDP_HEADER_SIZE] = {0};
	size_t header = 3 + pack_address(reply+3, label);
	/* SOCKS encapsulation must fit inside a single datagram on the client leg. */
	if((size_t)n + header > (s->relay_family == AF_INET ? 65507U : 65527U)) return 0;
	s->packets_back++;
	s->bytes_back += n;
#ifdef __linux__
	unsigned i = s->reply_count++;
	memcpy(s->reply_data[i], reply, header);
	unsigned iov_count = 1;
	if((size_t)n + header <= UDP_REPLY_SLOT) {
		memcpy(s->reply_data[i]+header, s->buffer, n);
		s->reply_iov[i][0] = (struct iovec){.iov_base = s->reply_data[i], .iov_len = n+header};
	} else {
		/* Pause all reads if blocked: the large payload lives in the shared buffer. */
		s->reply_iov[i][0] = (struct iovec){.iov_base = s->reply_data[i], .iov_len = header};
		s->reply_iov[i][1] = (struct iovec){.iov_base = s->buffer, .iov_len = n};
		iov_count = 2;
	}
	s->replies[i] = (struct mmsghdr){.msg_hdr = {
		.msg_name = s->client_connected ? NULL : &s->client,
		.msg_namelen = s->client_connected ? 0 : SOCKADDR_UNION_LENGTH(&s->client),
		.msg_iov = s->reply_iov[i], .msg_iovlen = iov_count,
	}};
	if(s->reply_count < UDP_REPLY_BATCH && iov_count == 1) return 0;
	int active = flush_replies(s);
	return s->reply_blocked || (active && n > UDP_BATCH_MAX_SIZE) ? 2 : active;
#else
	/* Scatter/gather adds the header without copying the payload. */
	struct iovec iov[2] = {{.iov_base = reply, .iov_len = header},
	                       {.iov_base = s->buffer, .iov_len = n}};
	struct msghdr msg = {
		.msg_name = s->client_connected ? NULL : &s->client,
		.msg_namelen = s->client_connected ? 0 : SOCKADDR_UNION_LENGTH(&s->client),
		.msg_iov = iov, .msg_iovlen = 2,
	};
	if(sendmsg(s->fds[1].fd, &msg, 0) != (ssize_t)(n+header)) return 0;
	return n > UDP_BATCH_MAX_SIZE ? 2 : 1;
#endif
}

static int64_t monotonic_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Why the TCP control connection woke poll; any event there ends the association. */
static const char *control_end_reason(int fd, short revents) {
	if(revents & POLLNVAL) return "control connection invalid";
	if(revents & POLLERR) return "control connection error";
	char c;
	ssize_t n = recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT);
	if(n == 0) return "client closed the control connection";
	if(n > 0) return "client sent data on the control connection";
	if(errno == EAGAIN || errno == EWOULDBLOCK) return "control connection hung up";
	return "control connection reset";
}

/* Returns why the association ended. */
static const char *relay_loop(struct udp_session *s, const union sockaddr_union *bindaddr, int timeout) {
	int64_t last_activity = timeout > 0 ? monotonic_ms() : 0;
	for(;;) {
		int wait = -1;
		if(timeout > 0) {
			int64_t remaining = (int64_t)timeout * 1000 - (monotonic_ms() - last_activity);
			if(remaining <= 0) return "idle timeout";
			wait = remaining > INT_MAX ? INT_MAX : remaining;
		}
#ifdef __linux__
		/* Backpressure keeps queued payloads intact and leaves TCP-close checks live. */
		s->fds[1].events = s->reply_blocked ? POLLOUT : POLLIN;
		s->fds[2].events = s->fds[3].events = s->reply_blocked ? 0 : POLLIN;
#endif
		int ready = poll(s->fds, 4, wait);
		if(ready < 0 && errno == EINTR) continue;
		if(ready < 0) return "poll error";
		if(!ready) continue;
		/* The association ends with the control connection, even under UDP load. */
		if(s->fds[0].revents) return control_end_reason(s->fds[0].fd, s->fds[0].revents);
		if(s->fds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) return "relay socket error";
		int active = 0;
#ifdef __linux__
		if(s->fds[1].revents & POLLOUT) active |= flush_replies(s);
#endif
		/* Amortize poll under load without starving TCP-close checks. */
		int batch;
		if(s->fds[1].revents & POLLIN) for(batch=0; batch<UDP_BATCH; batch++) {
			int result = relay_request(s, bindaddr);
			if(result < 0) break;
			active |= result;
			if(result > 1) break;
		}
		int i;
		for(i=2; i<4; i++) {
			int readable = s->fds[i].revents & POLLIN;
#ifdef __linux__
			readable &= !s->reply_blocked;
#endif
			if(readable) for(batch=0; batch<UDP_BATCH; batch++) {
				int result = relay_response(s, s->fds[i].fd);
				if(result < 0) break;
				active |= result;
				if(result > 1) break;
			}
			if(s->fds[i].revents & POLLERR) {
				/* Unconnected UDP sockets can report asynchronous ICMP errors. */
				int error;
				socklen_t len = sizeof error;
				getsockopt(s->fds[i].fd, SOL_SOCKET, SO_ERROR, &error, &len);
			}
		}
#ifdef __linux__
		if(!s->reply_blocked) active |= flush_replies(s);
#endif
		if(active && timeout > 0) last_activity = monotonic_ms();
	}
}

static int associate_failed(int fd, const char *peer, const char *why, int code) {
	udplog("client[%d] %s: udp associate failed: %s\n", fd, peer, why);
	return code;
}

int udp_associate(struct client *client, const unsigned char *request, size_t n,
                  const union sockaddr_union *bindaddr, int timeout) {
	union sockaddr_union requested, local, peer = client->addr;
	char name[256], peer_name[INET6_ADDRSTRLEN];
	normalize_address(&peer);
	format_ip(&peer, peer_name, sizeof peer_name);
	if(n < 4 || request[0] != 5 || request[1] != 3 || request[2])
		return associate_failed(client->fd, peer_name, "malformed request", 1);
	if(request[3] != 1 && request[3] != 3 && request[3] != 4)
		return associate_failed(client->fd, peer_name, "unsupported address type", 8);
	size_t len = parse_address(request+3, n-3, &requested, name);
	if(!len || len != n-3) return associate_failed(client->fd, peer_name, "malformed request", 1);
	struct udp_session *s = calloc(1, sizeof *s);
	if(!s) return associate_failed(client->fd, peer_name, "out of memory", 1);
	int i, result = 1;
	const char *failure = NULL;
	for(i=0; i<4; i++) s->fds[i] = (struct pollfd){.fd = -1, .events = POLLIN};
	s->fds[0].fd = client->fd;
	s->client_fd = client->fd;
	memcpy(s->client_name, peer_name, sizeof s->client_name);
	s->client = peer;
	/* The authenticated TCP peer, not a client-supplied address, owns the relay. */
	unsigned short port = request[3] == 3 ? requested.v4.sin_port : SOCKADDR_UNION_PORT(&requested);
	set_port(&s->client, port);
	socklen_t addrlen = sizeof local;
	if(getsockname(client->fd, (struct sockaddr *)&local, &addrlen)) {
		failure = "cannot read the listening address";
		goto out;
	}
	normalize_address(&local);
	s->relay_family = SOCKADDR_UNION_AF(&local);
	s->fds[1].fd = udp_socket(&local, 1);
	if(s->fds[1].fd < 0) {
		failure = errno == EADDRINUSE && relay_min ? "no free port in the -U relay range"
		                                           : "cannot open the relay socket";
		goto out;
	}
	addrlen = sizeof local;
	if(getsockname(s->fds[1].fd, (struct sockaddr *)&local, &addrlen)) {
		failure = "cannot read the relay address";
		goto out;
	}
	unsigned char reply[22] = {5, 0, 0};
	size_t replylen = 3 + pack_address(reply+3, &local), sent = 0;
	while(sent < replylen) {
		ssize_t written = send(client->fd, reply+sent, replylen-sent, 0);
		if(written < 0 && errno == EINTR) continue;
		if(written <= 0) {
			failure = "cannot send the reply to the client";
			goto out;
		}
		sent += written;
	}
	result = 0;
	char relay[INET6_ADDRSTRLEN + 8];
	format_endpoint(&local, relay, sizeof relay);
	udplog("client[%d] %s: udp associate, relay %s\n", client->fd, peer_name, relay);
	int64_t started = monotonic_ms();
	const char *reason = relay_loop(s, bindaddr, timeout);
	udplog("client[%d] %s: udp closed after %llds (%s), sent %llu packets/%llu bytes, received %llu packets/%llu bytes\n",
	       client->fd, peer_name, (long long)((monotonic_ms() - started) / 1000), reason,
	       (unsigned long long)s->packets_out, (unsigned long long)s->bytes_out,
	       (unsigned long long)s->packets_back, (unsigned long long)s->bytes_back);
	out:
	if(failure) associate_failed(client->fd, peer_name, failure, result);
	for(i=1; i<4; i++) if(s->fds[i].fd != -1) close(s->fds[i].fd);
	free(s);
	return result;
}
