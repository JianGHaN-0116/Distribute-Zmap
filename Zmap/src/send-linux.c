/*
 * Copyright 2023-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#define _GNU_SOURCE
#define __FAVOR_BSD 1
#define __USE_BSD 1

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <netpacket/packet.h>
#include <unistd.h>
#include <fcntl.h>
#include <linux/netlink.h>

#include "../lib/includes.h"
#include "../lib/logger.h"
#include "./send.h"
#include "./send-linux.h"
#include "state.h"

// Dummy address families for IPv4/IPv6
static struct sockaddr_ll sockaddr_v4;
// Dummy sockaddr for IPv6
static struct sockaddr_ll sockaddr_v6;

int send_run_init(dual_sock_t ds)
{
	struct ifreq if_idx;
	memset(&if_idx, 0, sizeof(if_idx));
	if (strlen(zconf.iface) >= IFNAMSIZ) {
		log_error("send", "device interface name (%s) too long\n", zconf.iface);
		return EXIT_FAILURE;
	}

	// Bind v4 socket to interface
	if (ds.has_v4) {
		if (zconf.send_ip_pkts && setsockopt(ds.v4.sock, SOL_SOCKET, SO_BINDTODEVICE,
						    zconf.iface, strlen(zconf.iface)) < 0) {
			log_error("send", "cannot bind IPv4 socket to device: %s", strerror(errno));
			return EXIT_FAILURE;
		}

		strncpy(if_idx.ifr_name, zconf.iface, IFNAMSIZ - 1);
		if (ioctl(ds.v4.sock, SIOCGIFINDEX, &if_idx) < 0) {
			log_error("send", "SIOCGIFINDEX: %s", strerror(errno));
			return EXIT_FAILURE;
		}

		memset((void *)&sockaddr_v4, 0, sizeof(struct sockaddr_ll));
		sockaddr_v4.sll_family = AF_PACKET;
		sockaddr_v4.sll_ifindex = if_idx.ifr_ifindex;
		sockaddr_v4.sll_halen = ETH_ALEN;
		sockaddr_v4.sll_protocol = htons(ETH_P_IP);
		memcpy(sockaddr_v4.sll_addr, zconf.gw_mac, ETH_ALEN);
	}

	// Bind v6 socket to interface
	if (ds.has_v6) {
		if (zconf.send_ip6_pkts && setsockopt(ds.v6.sock, SOL_SOCKET, SO_BINDTODEVICE,
						    zconf.iface, strlen(zconf.iface)) < 0) {
			log_error("send", "cannot bind IPv6 socket to device: %s", strerror(errno));
			return EXIT_FAILURE;
		}

		strncpy(if_idx.ifr_name, zconf.iface, IFNAMSIZ - 1);
		if (ioctl(ds.v6.sock, SIOCGIFINDEX, &if_idx) < 0) {
			log_error("send", "SIOCGIFINDEX (IPv6): %s", strerror(errno));
			return EXIT_FAILURE;
		}

		memset((void *)&sockaddr_v6, 0, sizeof(struct sockaddr_ll));
		sockaddr_v6.sll_family = AF_PACKET;
		sockaddr_v6.sll_ifindex = if_idx.ifr_ifindex;
		sockaddr_v6.sll_halen = ETH_ALEN;
		sockaddr_v6.sll_protocol = htons(ETH_P_IPV6);
		memcpy(sockaddr_v6.sll_addr, zconf.gw_mac6, ETH_ALEN);
	}

	return EXIT_SUCCESS;
}

int send_batch(dual_sock_t ds, batch_t *batch, int retries)
{
	if (batch->len == 0) {
		return EXIT_SUCCESS;
	}

	// Fast path for pure IPv6 scans: avoid split/build overhead for dual-stack batches.
	if (zconf.ipv6_only_scan && ds.has_v6) {
		struct mmsghdr v6_vec[MAX_BATCH];
		struct msghdr v6_msgs[MAX_BATCH];
		struct iovec v6_iovs[MAX_BATCH];
		int v6_count = 0;
		size_t buf_offset = zconf.send_ip6_pkts ? sizeof(struct ether_header) : 0;

		for (int i = 0; i < batch->len; ++i) {
			if (batch->packets[i].version != 6) {
				continue;
			}
			v6_iovs[v6_count].iov_base = batch->packets[i].buf + buf_offset;
			v6_iovs[v6_count].iov_len = batch->packets[i].len - buf_offset;
			v6_msgs[v6_count].msg_name = &sockaddr_v6;
			v6_msgs[v6_count].msg_namelen = sizeof(struct sockaddr_ll);
			v6_msgs[v6_count].msg_iov = &v6_iovs[v6_count];
			v6_msgs[v6_count].msg_iovlen = 1;
			v6_msgs[v6_count].msg_control = NULL;
			v6_msgs[v6_count].msg_controllen = 0;
			v6_msgs[v6_count].msg_flags = 0;
			v6_vec[v6_count].msg_hdr = v6_msgs[v6_count];
			v6_vec[v6_count].msg_len = v6_iovs[v6_count].iov_len;
			v6_count++;
		}

		if (v6_count == 0) {
			return EXIT_SUCCESS;
		}

		for (int attempt = 0; attempt < retries; attempt++) {
			int rv = sendmmsg(ds.v6.sock, v6_vec, v6_count, 0);
			if (rv < 0) {
				log_error("batch send (IPv6)", "sendmmsg: %s", strerror(errno));
				continue;
			}
			if (rv < v6_count) {
				log_warn("batch send (IPv6)", "sent %d/%d packets", rv, v6_count);
			}
			return rv;
		}

		return -1;
	}

	// Split batch by IP version first, since we can have separate
	// v4/v6 arrays with known maximum sizes
	struct mmsghdr v4_vec[MAX_BATCH];
	struct msghdr v4_msgs[MAX_BATCH];
	struct iovec v4_iovs[MAX_BATCH];
	int v4_count = 0;

	struct mmsghdr v6_vec[MAX_BATCH];
	struct msghdr v6_msgs[MAX_BATCH];
	struct iovec v6_iovs[MAX_BATCH];
	int v6_count = 0;

	for (int i = 0; i < batch->len; ++i) {
		size_t buf_offset = 0;
		struct iovec iov;
		void *name_ptr;
		socklen_t namelen;

		if (batch->packets[i].version == 6) {
			if (zconf.send_ip6_pkts) {
				buf_offset = sizeof(struct ether_header);
			}
			name_ptr = &sockaddr_v6;
			namelen = sizeof(struct sockaddr_ll);
		} else {
			if (zconf.send_ip_pkts) {
				buf_offset = sizeof(struct ether_header);
			}
			name_ptr = &sockaddr_v4;
			namelen = sizeof(struct sockaddr_ll);
		}
		iov.iov_base = batch->packets[i].buf + buf_offset;
		iov.iov_len = batch->packets[i].len - buf_offset;

		if (batch->packets[i].version == 6 && ds.has_v6) {
			v6_iovs[v6_count] = iov;
			memset(&v6_msgs[v6_count], 0, sizeof(struct msghdr));
			v6_msgs[v6_count].msg_name = name_ptr;
			v6_msgs[v6_count].msg_namelen = namelen;
			v6_msgs[v6_count].msg_iov = &v6_iovs[v6_count];
			v6_msgs[v6_count].msg_iovlen = 1;
			v6_vec[v6_count].msg_hdr = v6_msgs[v6_count];
			v6_vec[v6_count].msg_len = batch->packets[i].len - buf_offset;
			v6_count++;
		} else if (ds.has_v4) {
			v4_iovs[v4_count] = iov;
			memset(&v4_msgs[v4_count], 0, sizeof(struct msghdr));
			v4_msgs[v4_count].msg_name = name_ptr;
			v4_msgs[v4_count].msg_namelen = namelen;
			v4_msgs[v4_count].msg_iov = &v4_iovs[v4_count];
			v4_msgs[v4_count].msg_iovlen = 1;
			v4_vec[v4_count].msg_hdr = v4_msgs[v4_count];
			v4_vec[v4_count].msg_len = batch->packets[i].len - buf_offset;
			v4_count++;
		}
	}

	int total_sent = 0;
	int num_in_batch = batch->len;

	for (int attempt = 0; attempt < retries; attempt++) {
		int sent_this_round = 0;

		if (v4_count > 0 && ds.has_v4) {
			int rv = sendmmsg(ds.v4.sock, v4_vec, v4_count, 0);
			if (rv < 0) {
				log_error("batch send (IPv4)", "sendmmsg: %s", strerror(errno));
				continue;
			}
			sent_this_round += rv;
			if (rv < v4_count) {
				log_warn("batch send (IPv4)", "sent %d/%d packets", rv, v4_count);
			}
		}

		if (v6_count > 0 && ds.has_v6) {
			int rv = sendmmsg(ds.v6.sock, v6_vec, v6_count, 0);
			if (rv < 0) {
				log_error("batch send (IPv6)", "sendmmsg: %s", strerror(errno));
				continue;
			}
			sent_this_round += rv;
			if (rv < v6_count) {
				log_warn("batch send (IPv6)", "sent %d/%d packets", rv, v6_count);
			}
		}

		total_sent += sent_this_round;
		if (sent_this_round == num_in_batch) {
			break;
		}
	}

	return total_sent;
}
