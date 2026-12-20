#ifndef UDP_H
#define UDP_H

#include <stddef.h>
#include "server.h"

int udp_set_port_range(const char *range);
void udp_set_quiet(int quiet);

/* Returns a SOCKS5 reply code on setup failure, or zero after the session ends. */
int udp_associate(struct client *client, const unsigned char *request, size_t n,
                  const union sockaddr_union *bindaddr, int timeout);

#endif
