#define _GNU_SOURCE
#include "server.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

void log_line(const char *fmt, ...) {
	char buf[768];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	if(n < 0) return;
	if((size_t)n >= sizeof buf) {
		n = sizeof buf - 1;
		buf[n-1] = '\n';
	}
	if(write(2, buf, n) < 0) return;
}

void log_name(char *dst, size_t size, const char *src) {
	size_t i;
	for(i=0; i+1<size && src[i]; i++)
		dst[i] = src[i] > 0x20 && src[i] < 0x7f ? src[i] : '?';
	dst[i] = 0;
}

static int public_v4(uint32_t ip) {
	static const struct { uint32_t net; unsigned char bits; } refused[] = {
		{0x00000000, 8},  /* 0.0.0.0/8: 0.0.0.0 reaches this machine */
		{0x0a000000, 8},  /* 10.0.0.0/8 */
		{0x64400000, 10}, /* 100.64.0.0/10: carrier NAT, Tailscale */
		{0x7f000000, 8},  /* 127.0.0.0/8 */
		{0xa9fe0000, 16}, /* 169.254.0.0/16 */
		{0xac100000, 12}, /* 172.16.0.0/12 */
		{0xc0000000, 24}, /* 192.0.0.0/24 */
		{0xc0a80000, 16}, /* 192.168.0.0/16 */
		{0xc6120000, 15}, /* 198.18.0.0/15 */
		{0xe0000000, 3},  /* 224.0.0.0/3: multicast, reserved, broadcast */
	};
	for(size_t i=0; i<sizeof refused/sizeof *refused; i++)
		if(((ip ^ refused[i].net) >> (32 - refused[i].bits)) == 0) return 0;
	return 1;
}

static int public_v6(const unsigned char *a) {
	if((a[0] & 0xe0) != 0x20) return 0;            /* only 2000::/3 is global unicast */
	if(a[0] == 0x20 && a[1] == 0x02) return 0;     /* 2002::/16 embeds an IPv4 address */
	if(a[0] == 0x20 && a[1] == 0x01 && !a[2] && !a[3]) return 0; /* 2001::/32 too */
	return 1;
}

static int same_network(const unsigned char *a, const unsigned char *b, const unsigned char *mask, size_t n) {
	for(size_t i=0; i<n; i++) if((a[i] ^ b[i]) & mask[i]) return 0;
	return 1;
}

/* Addresses that reach this machine without being assigned to an interface, and multicast,
   which programs on this machine receive too. */
static int foreign_v4(uint32_t ip) {
	return ip >> 24 != 0 && ip >> 24 != 127 && ip >> 29 != 7;
}

static int foreign_v6(const unsigned char *a) {
	return a[0] != 0 && a[0] != 0xff;              /* ::/8 holds ::, ::1 and embedded IPv4 */
}

/* The network's own address (all host bits zero) is an anycast address that routers answer on. */
static int is_anycast(const unsigned char *ip, const unsigned char *own, const unsigned char *mask) {
	unsigned char host = 0;
	for(size_t i=0; i<16; i++) host |= ip[i] & ~mask[i];
	return !host && same_network(ip, own, mask, 16);
}

int destination_allowed(enum dest_policy policy, const union sockaddr_union *addr) {
	if(policy == DEST_ANY) return 1;
	int af = SOCKADDR_UNION_AF(addr);
	const unsigned char *ip;
	unsigned char mapped[4];
	size_t len = 4;
	if(af == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&addr->v6.sin6_addr)) {
		memcpy(mapped, &addr->v6.sin6_addr.s6_addr[12], 4);
		ip = mapped;
		af = AF_INET;
	} else if(af == AF_INET || af == AF_INET6) {
		ip = SOCKADDR_UNION_ADDRESS(addr);
		if(af == AF_INET6) len = 16;
	} else return 0;
	if(af == AF_INET) {
		uint32_t v4;
		memcpy(&v4, ip, 4);
		v4 = ntohl(v4);
		if(!(policy == DEST_PUBLIC ? public_v4(v4) : foreign_v4(v4))) return 0;
	} else if(!(policy == DEST_PUBLIC ? public_v6(ip) : foreign_v6(ip))) return 0;

	/* This machine's own addresses, and with DEST_PUBLIC the networks it is attached to: the WAN
	   address and LAN devices with global IPv6 addresses are public too. */
	struct ifaddrs *list, *i;
	if(getifaddrs(&list)) return 0;
	int ok = 1;
	for(i=list; i && ok; i=i->ifa_next) {
		if(!i->ifa_addr || i->ifa_addr->sa_family != af) continue;
		const union sockaddr_union *own = (const void *)i->ifa_addr, *mask = (const void *)i->ifa_netmask;
		const unsigned char *own_ip = SOCKADDR_UNION_ADDRESS(own);
		if(!memcmp(ip, own_ip, len)) ok = 0;
		else if(mask) {
			/* Some systems leave the netmask's family unset, so use the address family. */
			const unsigned char *m = af == AF_INET ? (const void *)&mask->v4.sin_addr
			                                       : (const void *)&mask->v6.sin6_addr;
			if(!m[0]) continue;
			if(policy == DEST_PUBLIC ? same_network(ip, own_ip, m, len)
			                         : af == AF_INET6 && is_anycast(ip, own_ip, m)) ok = 0;
		}
	}
	freeifaddrs(list);
	return ok;
}

int resolve(const char *host, unsigned short port, struct addrinfo** addr) {
	struct addrinfo hints = {
		.ai_family = AF_UNSPEC,
		.ai_socktype = SOCK_STREAM,
		.ai_flags = AI_PASSIVE,
	};
	char port_buf[8];
	snprintf(port_buf, sizeof port_buf, "%u", port);
	return getaddrinfo(host, port_buf, &hints, addr);
}

int resolve_sa(const char *host, unsigned short port, union sockaddr_union *res) {
	struct addrinfo *ainfo = 0;
	int ret;
	SOCKADDR_UNION_AF(res) = AF_UNSPEC;
	if((ret = resolve(host, port, &ainfo))) return ret;
	memcpy(res, ainfo->ai_addr, ainfo->ai_addrlen);
	freeaddrinfo(ainfo);
	return 0;
}

int bindtoip(int fd, union sockaddr_union *bindaddr) {
	socklen_t sz = SOCKADDR_UNION_LENGTH(bindaddr);
	if(sz)
		return bind(fd, (struct sockaddr*) bindaddr, sz);
	return 0;
}

int server_waitclient(struct server *server, struct client* client) {
	socklen_t clen = sizeof client->addr;
	return ((client->fd = accept(server->fd, (void*)&client->addr, &clen)) == -1)*-1;
}

int server_setup(struct server *server, const char* listenip, unsigned short port) {
	struct addrinfo *ainfo = 0;
	if(resolve(listenip, port, &ainfo)) return -1;
	struct addrinfo* p;
	int listenfd = -1;
	for(p = ainfo; p; p = p->ai_next) {
		if((listenfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) < 0)
			continue;
		int yes = 1;
		setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(int));
		if(bind(listenfd, p->ai_addr, p->ai_addrlen) < 0) {
			close(listenfd);
			listenfd = -1;
			continue;
		}
		break;
	}
	freeaddrinfo(ainfo);
	if(listenfd < 0) return -2;
	if(listen(listenfd, SOMAXCONN) < 0) {
		close(listenfd);
		return -3;
	}
	server->fd = listenfd;
	return 0;
}
