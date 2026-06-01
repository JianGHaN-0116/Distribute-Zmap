/*
 * Copyright 2021-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef BLACKLIST_H
#define BLACKLIST_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#include "ipaddr.h"

typedef struct bl_cidr_node {
	uint32_t ip_address;
	int prefix_len;
	struct bl_cidr_node *next;
} bl_cidr_node_t;

typedef struct bl_cidr_node6 {
	ipaddr6_t ip_address;
	int prefix_len;
	struct bl_cidr_node6 *next;
} bl_cidr_node6_t;

uint32_t blocklist_lookup_index(uint64_t index);

int blocklist_is_allowed(uint32_t s_addr);

int blocklist_is_allowed6(const ipaddr6_t *s_addr);

void blocklist_prefix(char *ip, int prefix_len);

void allowlist_prefix(char *ip, int prefix_len);

int blocklist_init(char *allowlist, char *blocklist, char **allowlist_entries,
		   size_t allowlist_entries_len, char **blocklist_entries,
		   size_t blocklist_entries_len, int ignore_invalid_hosts);

uint64_t blocklist_count_allowed(void);

uint64_t blocklist_count_not_allowed(void);

uint64_t blocklist_count_allowed6(void);

uint64_t blocklist_count_not_allowed6(void);

uint32_t blocklist_ip_to_index(uint32_t ip);

int blocklist_has_ipv6(void);

bl_cidr_node_t *get_blocklisted_cidrs(void);
bl_cidr_node_t *get_allowlisted_cidrs(void);

bl_cidr_node6_t *get_blocklisted_cidrs6(void);
bl_cidr_node6_t *get_allowlisted_cidrs6(void);

#endif
