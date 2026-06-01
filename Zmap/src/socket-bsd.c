/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include "socket.h"

#include <errno.h>

#include "../lib/includes.h"
#include "../lib/logger.h"

#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <net/bpf.h>

#include "state.h"

dual_sock_t get_dual_socket(UNUSED uint32_t id)
{
	dual_sock_t ds;
	memset(&ds, 0, sizeof(ds));
	ds.has_v4 = 0;
	ds.has_v6 = 0;

	// IPv4 socket
	int v4_fd = -1;
	if (zconf.send_ip_pkts) {
		v4_fd = socket(PF_INET, SOCK_RAW, IPPROTO_RAW);
		if (v4_fd == -1) {
			log_fatal("socket-bsd", "socket(PF_INET, SOCK_RAW) failed: %d %s",
				  errno, strerror(errno));
		}
		int yes = 1;
		if (setsockopt(v4_fd, IPPROTO_IP, IP_HDRINCL, &yes, sizeof(yes)) == -1) {
			log_fatal("socket-bsd", "setsockopt(IP_HDRINCL) failed: %d %s",
				  errno, strerror(errno));
		}
		ds.v4.sock = v4_fd;
		ds.has_v4 = 1;
	} else {
		// BPF for IPv4
		char file[32];
		int bpf_v4 = -1;
		for (int i = 0; i < 128; i++) {
			snprintf(file, sizeof(file), "/dev/bpf%d", i);
			bpf_v4 = open(file, O_WRONLY);
			if (bpf_v4 != -1 || errno != EBUSY)
				break;
		}
		if (bpf_v4 < 0) {
			log_fatal("socket-bsd", "could not get BPF device for IPv4");
		}
		struct ifreq ifr;
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, zconf.iface, sizeof(ifr.ifr_name));
		if (ioctl(bpf_v4, BIOCSETIF, (char *)&ifr) < 0) {
			close(bpf_v4);
			log_fatal("socket-bsd", "could not bind BPF IPv4 to %s", zconf.iface);
		}
		int write_addr_enable = 1;
		if (ioctl(bpf_v4, BIOCSHDRCMPLT, &write_addr_enable) < 0) {
			close(bpf_v4);
			log_fatal("socket-bsd", "BIOCSHDRCMPLT failed for IPv4");
		}
		ds.v4.sock = bpf_v4;
		ds.has_v4 = 1;
	}

	// IPv6 socket - use raw socket or separate BPF
	if (zconf.ipv6_enabled) {
		int v6_fd = -1;
		if (zconf.send_ip6_pkts) {
			v6_fd = socket(PF_INET6, SOCK_RAW, IPPROTO_RAW);
			if (v6_fd == -1) {
				log_warn("socket-bsd", "IPv6 raw socket failed: %d %s",
					 errno, strerror(errno));
			} else {
				int yes = 1;
				// On Linux this is IPV6_HDRINCL; on BSD use IPV6_PACKET_HDRINCL
#ifdef IPV6_HDRINCL
				setsockopt(v6_fd, IPPROTO_IPV6, IPV6_HDRINCL, &yes, sizeof(yes));
#endif
				ds.v6.sock = v6_fd;
				ds.has_v6 = 1;
			}
		} else {
			// Try to get a BPF for IPv6
			char file6[32];
			int bpf_v6 = -1;
			for (int i = 0; i < 128; i++) {
				snprintf(file6, sizeof(file6), "/dev/bpf%d", i);
				bpf_v6 = open(file6, O_WRONLY);
				if (bpf_v6 != -1 || errno != EBUSY)
					break;
			}
			if (bpf_v6 >= 0) {
				struct ifreq ifr6;
				memset(&ifr6, 0, sizeof(ifr6));
				strlcpy(ifr6.ifr_name, zconf.iface, sizeof(ifr6.ifr_name));
				if (ioctl(bpf_v6, BIOCSETIF, (char *)&ifr6) < 0) {
					close(bpf_v6);
				} else {
					int write_addr_enable = 1;
					ioctl(bpf_v6, BIOCSHDRCMPLT, &write_addr_enable);
					ds.v6.sock = bpf_v6;
					ds.has_v6 = 1;
				}
			}
		}
	}

	return ds;
}
