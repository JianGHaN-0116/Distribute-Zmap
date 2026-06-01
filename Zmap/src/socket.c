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

dual_sock_t get_dryrun_socket(void)
{
	dual_sock_t ds;
	memset(&ds, 0, sizeof(ds));
	ds.has_v4 = 0;
	ds.has_v6 = 0;

#if !(defined(PFRING) || defined(NETMAP))
	// Create a TCP socket to gather details about the system
	// such as source MAC address and IP address.
	ds.v4.sock = socket(AF_INET, SOCK_STREAM, 0);
	if (ds.v4.sock <= 0) {
		log_fatal("send", "couldn't create socket: %s", strerror(errno));
	}
	ds.has_v4 = 1;

	if (zconf.ipv6_enabled) {
		ds.v6.sock = socket(AF_INET6, SOCK_STREAM, 0);
		if (ds.v6.sock > 0) {
			ds.has_v6 = 1;
		}
	}
#endif

	return ds;
}
