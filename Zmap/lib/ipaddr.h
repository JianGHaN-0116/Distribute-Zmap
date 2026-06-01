/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef ZMAP_IPADDR_H
#define ZMAP_IPADDR_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define IPADDR_VERSION_IPV4 4
#define IPADDR_VERSION_IPV6 6

typedef struct {
	uint8_t addr8[16];
} ipaddr6_t;

typedef struct {
	int version;
	union {
		uint32_t v4;
		ipaddr6_t v6;
	};
} ipaddr_t;

#define IPV4_MAX_PREFIX 32
#define IPV6_MAX_PREFIX 128
#define IPV4_ADDR_LEN 4
#define IPV6_ADDR_LEN 16
#define IPV6_ADDRSTRLEN 46

ipaddr_t ipaddr_from_str(const char *str);
int ipaddr_to_str_buf(const ipaddr_t *a, char *buf, size_t buf_len);
char *ipaddr_to_str(const ipaddr_t *a);
int ipaddr_cmp(const ipaddr_t *a, const ipaddr_t *b);
uint32_t ipaddr_hash(const ipaddr_t *a);
uint32_t ipaddr_hash6(const ipaddr6_t *a);
bool ipaddr_is_loopback(const ipaddr_t *a);
bool ipaddr_is_linklocal(const ipaddr_t *a);
uint64_t ipaddr_count_subnet(int version, int prefix_len);
void ipaddr_netmask(ipaddr_t *a, int prefix_len);
uint64_t ipaddr_subnet_size(int prefix_len);
bool ipaddr_contains_prefix(const ipaddr_t *network, const ipaddr_t *addr, int prefix_len);
void ipaddr_inc(ipaddr_t *a);

#endif // ZMAP_IPADDR_H
