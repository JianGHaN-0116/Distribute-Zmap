/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include "ipaddr.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

ipaddr_t ipaddr_from_str(const char *str)
{
	ipaddr_t addr;
	addr.version = 0;
	addr.v4 = 0;

	if (!str || *str == '\0') {
		return addr;
	}

	if (inet_pton(AF_INET, str, &addr.v4) == 1) {
		addr.version = IPADDR_VERSION_IPV4;
		return addr;
	}

	if (inet_pton(AF_INET6, str, &addr.v6) == 1) {
		addr.version = IPADDR_VERSION_IPV6;
		return addr;
	}

	return addr;
}

int ipaddr_to_str_buf(const ipaddr_t *a, char *buf, size_t buf_len)
{
	if (!a || !buf || buf_len == 0) {
		return -1;
	}

	if (a->version == IPADDR_VERSION_IPV4) {
		uint8_t *p = (uint8_t *)&a->v4;
		return snprintf(buf, buf_len, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
	} else if (a->version == IPADDR_VERSION_IPV6) {
		return snprintf(buf, buf_len, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
			       a->v6.addr8[0], a->v6.addr8[1], a->v6.addr8[2], a->v6.addr8[3],
			       a->v6.addr8[4], a->v6.addr8[5], a->v6.addr8[6], a->v6.addr8[7],
			       a->v6.addr8[8], a->v6.addr8[9], a->v6.addr8[10], a->v6.addr8[11],
			       a->v6.addr8[12], a->v6.addr8[13], a->v6.addr8[14], a->v6.addr8[15]);
	}

	buf[0] = '\0';
	return -1;
}

char *ipaddr_to_str(const ipaddr_t *a)
{
	static char buf[IPV6_ADDRSTRLEN];
	ipaddr_to_str_buf(a, buf, sizeof(buf));
	return buf;
}

int ipaddr_cmp(const ipaddr_t *a, const ipaddr_t *b)
{
	if (!a || !b) {
		return a ? 1 : (b ? -1 : 0);
	}
	if (a->version != b->version) {
		return a->version - b->version;
	}
	if (a->version == IPADDR_VERSION_IPV4) {
		return (a->v4 > b->v4) ? 1 : (a->v4 < b->v4) ? -1 : 0;
	}
	if (a->version == IPADDR_VERSION_IPV6) {
		return memcmp(a->v6.addr8, b->v6.addr8, 16);
	}
	return 0;
}

uint32_t ipaddr_hash(const ipaddr_t *a)
{
	if (!a) {
		return 0;
	}
	if (a->version == IPADDR_VERSION_IPV4) {
		uint32_t h = a->v4;
		h ^= (h >> 16);
		h *= 0x85ebca6b;
		h ^= (h >> 13);
		h *= 0xc2b2ae35;
		h ^= (h >> 16);
		return h;
	}
	uint32_t h = 0;
	for (int i = 0; i < 16; i += 4) {
		h ^= a->v6.addr8[i + 0] | ((uint32_t)a->v6.addr8[i + 1] << 8) |
		     ((uint32_t)a->v6.addr8[i + 2] << 16) | ((uint32_t)a->v6.addr8[i + 3] << 24);
		h *= 0x85ebca6b;
		h ^= (h >> 13);
		h *= 0xc2b2ae35;
		h ^= (h >> 16);
	}
	return h;
}

uint32_t ipaddr_hash6(const ipaddr6_t *a)
{
	if (!a) return 0;
	uint32_t h = 0;
	for (int i = 0; i < 16; i += 4) {
		h ^= a->addr8[i + 0] | ((uint32_t)a->addr8[i + 1] << 8) |
		     ((uint32_t)a->addr8[i + 2] << 16) | ((uint32_t)a->addr8[i + 3] << 24);
		h *= 0x85ebca6b;
		h ^= (h >> 13);
		h *= 0xc2b2ae35;
		h ^= (h >> 16);
	}
	return h;
}

bool ipaddr_is_loopback(const ipaddr_t *a)
{
	if (!a) {
		return false;
	}
	if (a->version == IPADDR_VERSION_IPV4) {
		return a->v4 == 0x7F000001;
	}
	if (a->version == IPADDR_VERSION_IPV6) {
		return a->v6.addr8[0] == 0 && a->v6.addr8[1] == 0 && a->v6.addr8[2] == 0 &&
		       a->v6.addr8[3] == 0 && a->v6.addr8[4] == 0 && a->v6.addr8[5] == 0 &&
		       a->v6.addr8[6] == 0 && a->v6.addr8[7] == 0 && a->v6.addr8[8] == 0 &&
		       a->v6.addr8[9] == 0 && a->v6.addr8[10] == 0 && a->v6.addr8[11] == 0 &&
		       a->v6.addr8[12] == 0 && a->v6.addr8[13] == 0 && a->v6.addr8[14] == 0 &&
		       a->v6.addr8[15] == 1;
	}
	return false;
}

bool ipaddr_is_linklocal(const ipaddr_t *a)
{
	if (!a) {
		return false;
	}
	if (a->version == IPADDR_VERSION_IPV4) {
		uint8_t b = (uint8_t)((a->v4 >> 24) & 0xFF);
		return b == 169 && ((a->v4 >> 16) & 0xFF) == 254;
	}
	if (a->version == IPADDR_VERSION_IPV6) {
		return a->v6.addr8[0] == 0xFE && (a->v6.addr8[1] & 0xC0) == 0x80;
	}
	return false;
}

uint64_t ipaddr_subnet_size(int prefix_len)
{
	if (prefix_len <= 0) {
		return 0;
	}
	if (prefix_len >= 64) {
		return UINT64_MAX;
	}
	return (uint64_t)1 << (prefix_len);
}

uint64_t ipaddr_count_subnet(int version, int prefix_len)
{
	if (version == IPADDR_VERSION_IPV4) {
		if (prefix_len < 0 || prefix_len > 32) {
			return 0;
		}
		return (uint64_t)1 << (32 - prefix_len);
	} else if (version == IPADDR_VERSION_IPV6) {
		if (prefix_len < 0 || prefix_len > 128) {
			return 0;
		}
		if (prefix_len >= 64) {
			return (uint64_t)1 << (prefix_len - 64);
		}
		return (uint64_t)1 << prefix_len;
	}
	return 0;
}

void ipaddr_netmask(ipaddr_t *a, int prefix_len)
{
	if (!a || prefix_len < 0) {
		return;
	}

	if (a->version == IPADDR_VERSION_IPV4) {
		uint32_t mask;
		if (prefix_len >= 32) {
			mask = 0xFFFFFFFF;
		} else {
			mask = ((uint32_t)0xFFFFFFFF) << (32 - prefix_len);
		}
		a->v4 &= mask;
	} else if (a->version == IPADDR_VERSION_IPV6) {
		if (prefix_len <= 0) {
			memset(a->v6.addr8, 0, 16);
			return;
		}
		int full_bytes = prefix_len / 8;
		int remaining_bits = prefix_len % 8;

		if (full_bytes > 0) {
			memset(a->v6.addr8 + full_bytes, 0, 16 - full_bytes);
		}
		if (remaining_bits > 0) {
			uint8_t mask_byte = 0xFF << (8 - remaining_bits);
			if (full_bytes < 16) {
				a->v6.addr8[full_bytes] &= mask_byte;
			}
		}
	}
}

bool ipaddr_contains_prefix(const ipaddr_t *network, const ipaddr_t *addr, int prefix_len)
{
	if (!network || !addr || network->version != addr->version || prefix_len < 0) {
		return false;
	}

	ipaddr_t masked_addr = *addr;
	ipaddr_netmask(&masked_addr, prefix_len);

	if (network->version == IPADDR_VERSION_IPV4) {
		if (prefix_len > 32) {
			return false;
		}
		return network->v4 == masked_addr.v4;
	} else if (network->version == IPADDR_VERSION_IPV6) {
		if (prefix_len > 128) {
			return false;
		}
		return memcmp(network->v6.addr8, masked_addr.v6.addr8, 16) == 0;
	}

	return false;
}

void ipaddr_inc(ipaddr_t *a)
{
	if (!a) {
		return;
	}

	if (a->version == IPADDR_VERSION_IPV4) {
		a->v4 = ntohl(ntohl(a->v4) + 1);
	} else if (a->version == IPADDR_VERSION_IPV6) {
		uint32_t carry = 1;
		for (int i = 15; i >= 0 && carry; i--) {
			uint32_t sum = (uint32_t)a->v6.addr8[i] + carry;
			a->v6.addr8[i] = (uint8_t)(sum & 0xFF);
			carry = sum >> 8;
		}
	}
}
