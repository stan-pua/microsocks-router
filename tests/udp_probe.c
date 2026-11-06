#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Loopback-only echo/benchmark helper, usable on routers without Python. */
static void fail(const char *what) {
	perror(what);
	exit(1);
}

static double now(void) {
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts)) fail("clock_gettime");
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void read_all(int fd, unsigned char *buf, size_t n) {
	while(n) {
		ssize_t r = recv(fd, buf, n, 0);
		if(r <= 0) fail("SOCKS receive");
		buf += r;
		n -= r;
	}
}

static int listener(int af, int type, int port) {
	int fd = socket(af, type, 0), yes = 1;
	if(fd < 0) fail("socket");
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
	if(af == AF_INET) {
		struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
		                          .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
		if(bind(fd, (struct sockaddr *)&addr, sizeof addr)) fail("bind IPv4");
	} else {
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof yes);
		struct sockaddr_in6 addr = {.sin6_family = AF_INET6, .sin6_port = htons(port),
		                           .sin6_addr = IN6ADDR_LOOPBACK_INIT};
		if(bind(fd, (struct sockaddr *)&addr, sizeof addr)) fail("bind IPv6");
	}
	if(type == SOCK_STREAM && listen(fd, 16)) fail("listen");
	return fd;
}

static void echo(int port) {
	struct pollfd fds[68];
	for(int i=0; i<68; i++) fds[i] = (struct pollfd){.fd = -1, .events = POLLIN};
	for(int i=0; i<4; i++)
		fds[i].fd = listener(i%2 ? AF_INET6 : AF_INET, i<2 ? SOCK_DGRAM : SOCK_STREAM, port);
	unsigned char buf[65536];
	for(;;) {
		if(poll(fds, 68, -1) < 0) {
			if(errno == EINTR) continue;
			fail("poll");
		}
		for(int i=0; i<68; i++) {
			if(!fds[i].revents) continue;
			if(i<2) {
				struct sockaddr_storage peer;
				socklen_t len = sizeof peer;
				ssize_t n = recvfrom(fds[i].fd, buf, sizeof buf, 0, (struct sockaddr *)&peer, &len);
				if(n >= 0) sendto(fds[i].fd, buf, n, 0, (struct sockaddr *)&peer, len);
			} else if(i<4) {
				int fd = accept(fds[i].fd, NULL, NULL), j;
				if(fd < 0) continue;
				for(j=4; j<68 && fds[j].fd != -1; j++);
				if(j == 68) close(fd);
				else fds[j].fd = fd;
			} else {
				ssize_t n = recv(fds[i].fd, buf, sizeof buf, 0);
				if(n <= 0 || send(fds[i].fd, buf, n, MSG_NOSIGNAL) != n) {
					close(fds[i].fd);
					fds[i].fd = -1;
				}
			}
		}
	}
}

static unsigned long long process_ticks(int pid, long *rss) {
	char path[64], line[2048];
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	FILE *f = fopen(path, "r");
	if(!f || !fgets(line, sizeof line, f)) fail("process stat");
	fclose(f);
	char *start = strrchr(line, ')');
	if(!start) fail("process stat format");
	unsigned long long ticks = 0;
	int field = 3;
	for(char *p = strtok(start+2, " "); p; p = strtok(NULL, " "), field++) {
		if(field == 14 || field == 15) ticks += strtoull(p, NULL, 10);
		if(field == 24) *rss = strtol(p, NULL, 10) * (sysconf(_SC_PAGESIZE)/1024);
	}
	return ticks;
}

static void bench(int socks, int proxy_port, int echo_port, int size, int seconds, int window, int pid) {
	if(size < 1 || size > 65000 || seconds < 1 || window < 1 || window > 128) exit(2);
	struct sockaddr_in relay = {.sin_family = AF_INET, .sin_port = htons(echo_port),
	                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int control = -1, header = socks ? 10 : 0;
	unsigned char packet[65536] = {0}, received[65536];
	if(socks) {
		control = socket(AF_INET, SOCK_STREAM, 0);
		relay.sin_port = htons(proxy_port);
		if(control < 0 || connect(control, (struct sockaddr *)&relay, sizeof relay)) fail("SOCKS connect");
		if(send(control, "\5\1\0", 3, 0) != 3) fail("SOCKS greeting");
		read_all(control, received, 2);
		if(received[0] != 5 || received[1]) exit(1);
		unsigned char request[10] = {5, 3, 0, 1};
		if(send(control, request, sizeof request, 0) != sizeof request) fail("SOCKS request");
		read_all(control, received, 10);
		if(received[0] != 5 || received[1] || received[3] != 1) exit(1);
		memcpy(&relay.sin_addr, received+4, 4);
		memcpy(&relay.sin_port, received+8, 2);
		packet[3] = 1;
		memcpy(packet+4, &relay.sin_addr, 4);
		unsigned short port = htons(echo_port);
		memcpy(packet+8, &port, 2);
	}
	memset(packet+header, 0x5a, size);
	int fd = socket(AF_INET, SOCK_DGRAM, 0), buffer = 4*1024*1024;
	if(fd < 0 || connect(fd, (struct sockaddr *)&relay, sizeof relay)) fail("UDP connect");
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof buffer);
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof buffer);
	struct pollfd pfd = {.fd = fd, .events = POLLIN};
	unsigned long long sent = 0, replies = 0, bad = 0, before = 0;
	long rss = 0;
	if(pid) before = process_ticks(pid, &rss);
	double start = now(), deadline = start + seconds;
	while(now() < deadline) {
		while(sent-replies < (unsigned)window) {
			if(send(fd, packet, size+header, MSG_DONTWAIT) != size+header) break;
			sent++;
		}
		if(poll(&pfd, 1, 20) <= 0) continue;
		ssize_t n;
		while((n = recv(fd, received, sizeof received, MSG_DONTWAIT)) >= 0) {
			if(n != size+header || memcmp(received+header, packet+header, size)) bad++;
			replies++;
		}
	}
	double elapsed = now()-start, cpu = 0;
	if(pid) cpu = 100.0*(process_ticks(pid, &rss)-before)/sysconf(_SC_CLK_TCK)/elapsed;
	printf("{\"mode\":\"%s\",\"payload\":%d,\"window\":%d,\"seconds\":%.3f,"
	       "\"sent\":%llu,\"received\":%llu,\"bad\":%llu,\"pps\":%.0f,"
	       "\"mbps\":%.2f,\"proxy_cpu_percent\":%.2f,\"proxy_rss_kib\":%ld}\n",
	       socks ? "socks" : "direct", size, window, elapsed, sent, replies, bad,
	       replies/elapsed, 8.0*size*replies/elapsed/1e6, cpu, rss);
	close(fd);
	if(control >= 0) close(control);
}

static void echo_network(int port, const char *bind_address, const char *allowed_client) {
int fd = socket(AF_INET6, SOCK_DGRAM, 0);
struct sockaddr_in6 local = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
struct in6_addr allowed;
if(fd < 0 || inet_pton(AF_INET6, bind_address, &local.sin6_addr) != 1 ||
inet_pton(AF_INET6, allowed_client, &allowed) != 1) fail("echo-net address");
if(bind(fd, (struct sockaddr *)&local, sizeof local)) fail("echo-net bind");
unsigned char packet[65536];
for(;;) {
struct sockaddr_in6 source;
socklen_t len = sizeof source;
ssize_t n = recvfrom(fd, packet, sizeof packet, 0, (struct sockaddr *)&source, &len);
if(n >= 0 && !memcmp(&source.sin6_addr, &allowed, sizeof allowed))
sendto(fd, packet, n, 0, (struct sockaddr *)&source, len);
}
}

int main(int argc, char **argv) {
if(argc == 3 && !strcmp(argv[1], "echo")) echo(atoi(argv[2]));
else if(argc == 5 && !strcmp(argv[1], "echo-net"))
echo_network(atoi(argv[2]), argv[3], argv[4]);
	else if(argc == 8 && (!strcmp(argv[1], "socks") || !strcmp(argv[1], "direct")))
		bench(!strcmp(argv[1], "socks"), atoi(argv[2]), atoi(argv[3]), atoi(argv[4]),
		      atoi(argv[5]), atoi(argv[6]), atoi(argv[7]));
	else {
fprintf(stderr, "usage: udp_probe echo PORT | echo-net PORT BIND_IPV6 CLIENT_IPV6 | {socks|direct} PROXY_PORT ECHO_PORT BYTES SECONDS WINDOW PID\n");
		return 2;
	}
	return 0;
}
