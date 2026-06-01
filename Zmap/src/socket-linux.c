/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include "socket.h"

#include <string.h>
#include <errno.h>

#include "../lib/includes.h"
#include "../lib/logger.h"

#include "state.h"

dual_sock_t get_dual_socket(UNUSED uint32_t id)
{
	dual_sock_t ds;
	memset(&ds, 0, sizeof(ds));
	ds.has_v4 = 0;
	ds.has_v6 = 0;

	// IPv4 socket
	if (!zconf.ipv6_only_scan && (!zconf.send_ip_pkts || zconf.gw_mac_set)) {
		int sock_v4;
		if (zconf.send_ip_pkts) {
			sock_v4 = socket(PF_INET, SOCK_RAW, IPPROTO_RAW);
		} else {
			sock_v4 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
		}
		if (sock_v4 <= 0) {
			log_fatal("send", "couldn't create IPv4 socket: %s", strerror(errno));
		}
		ds.v4.sock = sock_v4;
		ds.has_v4 = 1;
	}

	// IPv6 socket
	if (zconf.ipv6_enabled && (!zconf.send_ip6_pkts || zconf.gw_mac6_set)) {
		int sock_v6;
		if (zconf.send_ip6_pkts) {
			sock_v6 = socket(PF_INET6, SOCK_RAW, IPPROTO_RAW);
		} else {
			sock_v6 = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
		}
		if (sock_v6 <= 0) {
			log_warn("send", "couldn't create IPv6 socket: %s", strerror(errno));
		} else {
			ds.v6.sock = sock_v6;
			ds.has_v6 = 1;
		}
	}

	return ds;
}
