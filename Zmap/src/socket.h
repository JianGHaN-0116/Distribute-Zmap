/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef ZMAP_SOCKET_H
#define ZMAP_SOCKET_H

#include <stdint.h>

#include "../lib/includes.h"

#if defined(PFRING) && defined(NETMAP)
#error "PFRING and NETMAP are mutually exclusive, only define one of them"
#endif

#ifdef PFRING
#include <pfring_zc.h>
#endif

typedef union {
#ifdef PFRING
	struct {
		pfring_zc_queue *queue;
		pfring_zc_pkt_buff **buffers;
		int idx;
	} pf;
#elif defined(NETMAP)
	struct {
		uint32_t tx_ring_idx;
		int tx_ring_fd;
	} nm;
#else
	int sock;
#endif
} sock_t;

// Dual-stack socket container: holds both IPv4 and IPv6 sockets
typedef struct {
	sock_t v4;
	sock_t v6;
	int has_v4;
	int has_v6;
} dual_sock_t;

dual_sock_t get_dryrun_socket(void);
dual_sock_t get_dual_socket(uint32_t id);

#endif /* ZMAP_SOCKET_H */
