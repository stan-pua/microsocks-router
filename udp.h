#ifndef UDP_H
#define UDP_H

#include <stddef.h>
#include "server.h"

int udp_set_port_range(const char *range);
void udp_set_quiet(int quiet);
void udp_set_dest_policy(enum dest_policy policy);
int udp_set_dns_redirect(const char *spec);
/* Returns the -D resolver as text (and copies its address), or NULL when -D is not set. */
const char *udp_dns_redirect(union sockaddr_union *addr);

/* Returns a SOCKS5 reply code on setup failure, or zero after the session ends. */
int udp_associate(struct client *client, const unsigned char *request, size_t n,
                  const union sockaddr_union *bindaddr, int timeout);

#endif
