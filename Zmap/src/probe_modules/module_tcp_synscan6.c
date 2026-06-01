/*
 * ZMap IPv6 TCP SYN Scan Probe Module
 * Copyright 2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <assert.h>
#include <math.h>

#include "../../lib/includes.h"
#include "../../lib/ipaddr.h"
#include "../fieldset.h"
#include "logger.h"
#include "module_tcp_synscan.h"
#include "probe_modules.h"
#include "packet.h"
#include "validate.h"

#include <netinet/ip6.h>

// defaults
static uint8_t zmap_tcp_synscan6_tcp_header_len = 20;
static uint8_t zmap_tcp_synscan6_packet_len = 54;
static bool should_validate_src_port = true;

probe_module_t module_tcp_synscan6;

static uint16_t num_source_ports;
static uint8_t os_for_tcp_options;
static uint32_t tcp6_header_const_sum;

static inline uint32_t sum_u16_words(const uint16_t *w, size_t n)
{
	uint32_t sum = 0;
	for (size_t i = 0; i < n; i++) {
		sum += w[i];
	}
	return sum;
}

static inline uint16_t tcp6_checksum_fast(const uint32_t *src_ip6,
					  const uint32_t *dst_ip6,
					  const struct tcphdr *tcp)
{
	uint32_t sum = 0;
	const uint16_t *src16 = (const uint16_t *)src_ip6;
	const uint16_t *dst16 = (const uint16_t *)dst_ip6;
	const uint16_t *seq16 = (const uint16_t *)&tcp->th_seq;

	// Pseudo-header: src/dst IPv6 addresses, TCP length, next-header value.
	sum += sum_u16_words(src16, 8);
	sum += sum_u16_words(dst16, 8);
	sum += htons(zmap_tcp_synscan6_tcp_header_len);
	sum += htons(IPPROTO_TCP);

	// Precomputed TCP header contribution with mutable fields set to zero.
	sum += tcp6_header_const_sum;

	// Add mutable per-packet fields.
	sum += tcp->th_sport;
	sum += tcp->th_dport;
	sum += seq16[0] + seq16[1];

	// Fold carries to 16 bits and take one's complement.
	while (sum >> 16) {
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	return (uint16_t)(~sum);
}

static int synscan6_global_initialize(struct state_conf *state)
{
	num_source_ports =
	    state->source_port_last - state->source_port_first + 1;
	if (state->validate_source_port_override == VALIDATE_SRC_PORT_DISABLE_OVERRIDE) {
		log_debug("tcp_synscan6", "disabling source port validation");
		should_validate_src_port = false;
	}
	if (!state->probe_args) {
		state->probe_args = (char *)"windows";
	}
	if (strcmp(state->probe_args, "smallest-probes") == 0) {
		os_for_tcp_options = SMALLEST_PROBES_OS_OPTIONS;
		zmap_tcp_synscan6_tcp_header_len = 24;
		zmap_tcp_synscan6_packet_len = 58;
	} else if (strcmp(state->probe_args, "bsd") == 0) {
		os_for_tcp_options = BSD_OS_OPTIONS;
		zmap_tcp_synscan6_tcp_header_len = 44;
		zmap_tcp_synscan6_packet_len = 78;
	} else if (strcmp(state->probe_args, "windows") == 0) {
		os_for_tcp_options = WINDOWS_OS_OPTIONS;
		zmap_tcp_synscan6_tcp_header_len = 32;
		zmap_tcp_synscan6_packet_len = 66;
	} else if (strcmp(state->probe_args, "linux") == 0) {
		os_for_tcp_options = LINUX_OS_OPTIONS;
		zmap_tcp_synscan6_tcp_header_len = 40;
		zmap_tcp_synscan6_packet_len = 74;
	} else {
		log_fatal("tcp_synscan6", "unknown probe-args: %s", state->probe_args);
	}
	module_tcp_synscan6.max_packet_length = zmap_tcp_synscan6_packet_len;
	assert(zmap_tcp_synscan6_packet_len - zmap_tcp_synscan6_tcp_header_len == 34);

	return EXIT_SUCCESS;
}

static int synscan6_prepare_packet(void *buf, macaddr_t *src, macaddr_t *gw,
				  UNUSED void *arg_ptr)
{
	struct ether_header *eth_header = (struct ether_header *)buf;
	make_eth_header(eth_header, src, gw);
	struct ip6_hdr *ip6_header = (struct ip6_hdr *)(&eth_header[1]);
	memset(ip6_header, 0, sizeof(struct ip6_hdr));
	ip6_header->ip6_flow = htonl(0x60000000); // version 6, traffic class 0
	ip6_header->ip6_plen = htons(zmap_tcp_synscan6_tcp_header_len);
	ip6_header->ip6_nxt = IPPROTO_TCP;
	ip6_header->ip6_hlim = 64;

	struct tcphdr *tcp_header = (struct tcphdr *)(&ip6_header[1]);
	make_tcp_header(tcp_header, TH_SYN);
	set_tcp_options(tcp_header, os_for_tcp_options);

	// Mutable fields are set in make_packet6; keep them zero so we can
	// precompute the constant portion of checksum input once.
	tcp_header->th_sport = 0;
	tcp_header->th_dport = 0;
	tcp_header->th_seq = 0;
	tcp_header->th_sum = 0;

	tcp6_header_const_sum =
	    sum_u16_words((const uint16_t *)tcp_header,
		      zmap_tcp_synscan6_tcp_header_len / 2);
	return EXIT_SUCCESS;
}

static int synscan6_make_packet(void *buf, size_t *buf_len,
			       uint32_t *src_ip6, uint32_t *dst_ip6,
			       port_n_t dport, uint8_t ttl,
			       uint32_t *validation, int probe_num,
			       UNUSED void *arg)
{
	struct ether_header *eth_header = (struct ether_header *)buf;
	struct ip6_hdr *ip6_header = (struct ip6_hdr *)(&eth_header[1]);
	struct tcphdr *tcp_header = (struct tcphdr *)(&ip6_header[1]);
	uint32_t tcp_seq = validation[0];

	// Copy 4 x 32-bit parts into IPv6 source/dest
	uint32_t *src = (uint32_t *)&ip6_header->ip6_src;
	uint32_t *dst = (uint32_t *)&ip6_header->ip6_dst;
	src[0] = src_ip6[0]; src[1] = src_ip6[1];
	src[2] = src_ip6[2]; src[3] = src_ip6[3];
	dst[0] = dst_ip6[0]; dst[1] = dst_ip6[1];
	dst[2] = dst_ip6[2]; dst[3] = dst_ip6[3];

	ip6_header->ip6_hlim = ttl;

	port_h_t sport = get_src_port(num_source_ports, probe_num, validation);
	tcp_header->th_sport = htons(sport);
	tcp_header->th_dport = dport;
	tcp_header->th_seq = tcp_seq;
	tcp_header->th_sum = tcp6_checksum_fast(src_ip6, dst_ip6, tcp_header);

	*buf_len = zmap_tcp_synscan6_packet_len;
	return EXIT_SUCCESS;
}

static void synscan6_print_packet(FILE *fp, void *packet)
{
	struct ether_header *ethh = (struct ether_header *)packet;
	struct ip6_hdr *ip6h = (struct ip6_hdr *)&ethh[1];
	struct tcphdr *tcph = (struct tcphdr *)&ip6h[1];
	if (zconf.fast_dryrun) {
		uint8_t *dest_ip = (uint8_t *)&ip6h->ip6_dst;
		uint16_t dport = tcph->th_dport;
		fwrite(dest_ip, 16, 1, fp);
		fwrite(&dport, 2, 1, fp);
		return;
	}
	fprintf(fp, "tcp { src: %u | dst: %u | seq: %u | cksum: %#04X }\n",
		ntohs(tcph->th_sport), ntohs(tcph->th_dport),
		ntohl(tcph->th_seq), ntohs(tcph->th_sum));
	fprintf(fp, "ip6 { src: %s | dst: %s | nxt: %u | hlim: %u }\n",
		inet_ntop(AF_INET6, &ip6h->ip6_src, (char[46]){0}, 46),
		inet_ntop(AF_INET6, &ip6h->ip6_dst, (char[46]){0}, 46),
		ip6h->ip6_nxt, ip6h->ip6_hlim);
	fprintf_eth_header(fp, ethh);
	fprintf(fp, PRINT_PACKET_SEP);
}

static int synscan6_validate_packet(const uint8_t *frame, uint32_t len,
				   ipaddr6_t *src_ip, uint32_t *validation,
				   const struct port_conf *ports)
{
	struct ether_header *eth = (struct ether_header *)frame;
	if (ntohs(eth->ether_type) == ETHERTYPE_IPV6) {
		struct ip6_hdr *ip6 = (struct ip6_hdr *)(frame + sizeof(*eth));
		if ((size_t)(ip6 + 1) - (size_t)frame > len) {
			return PACKET_INVALID;
		}
		if (ip6->ip6_nxt != IPPROTO_TCP) {
			return PACKET_INVALID;
		}
		struct tcphdr *tcp = (struct tcphdr *)(ip6 + 1);
		if ((uint8_t *)(tcp + 1) - frame > (signed)len) {
			return PACKET_INVALID;
		}

		port_h_t sport = ntohs(tcp->th_sport);
		port_h_t dport = ntohs(tcp->th_dport);

		if (should_validate_src_port && !check_src_port(sport, ports)) {
			return PACKET_INVALID;
		}
		if (!check_dst_port(dport, num_source_ports, validation)) {
			return PACKET_INVALID;
		}
		if (!blocklist_is_allowed6(src_ip)) {
			return PACKET_INVALID;
		}
		if (tcp->th_flags & TH_RST) {
			if (htonl(tcp->th_ack) != htonl(validation[0]) &&
			    htonl(tcp->th_ack) != htonl(validation[0]) + 1) {
				return PACKET_INVALID;
			}
		} else {
			if (htonl(tcp->th_ack) != htonl(validation[0]) + 1) {
				return PACKET_INVALID;
			}
		}
		return PACKET_VALID;
	}
	return PACKET_INVALID;
}

static void synscan6_process_packet(const u_char *packet, uint32_t len,
				   fieldset_t *fs, UNUSED uint32_t *validation,
				   UNUSED struct timespec ts)
{
	struct ether_header *eth = (struct ether_header *)packet;
	if (ntohs(eth->ether_type) != ETHERTYPE_IPV6) {
		return;
	}
	struct ip6_hdr *ip6 = (struct ip6_hdr *)(packet + sizeof(*eth));
	struct tcphdr *tcp = (struct tcphdr *)(ip6 + 1);

	if ((uint8_t *)(tcp + 1) - packet > (signed)len) {
		return;
	}

	char addr_str[INET6_ADDRSTRLEN];
	fs_add_string(fs, "saddr6",
		strdup(inet_ntop(AF_INET6, &ip6->ip6_src, addr_str, sizeof(addr_str))), 1);
	fs_add_string(fs, "daddr6",
		strdup(inet_ntop(AF_INET6, &ip6->ip6_dst, addr_str, sizeof(addr_str))), 1);
	fs_add_uint64(fs, "sport", (uint64_t)ntohs(tcp->th_sport));
	fs_add_uint64(fs, "dport", (uint64_t)ntohs(tcp->th_dport));
	fs_add_uint64(fs, "seqnum", (uint64_t)ntohl(tcp->th_seq));
	fs_add_uint64(fs, "acknum", (uint64_t)ntohl(tcp->th_ack));
	fs_add_uint64(fs, "window", (uint64_t)ntohs(tcp->th_win));
	fs_add_null(fs, "tcpopt_mss");
	fs_add_null(fs, "tcpopt_wscale");
	fs_add_null(fs, "tcpopt_sack_perm");
	fs_add_null(fs, "tcpopt_ts_val");
	fs_add_null(fs, "tcpopt_ts_ecr");
	if (tcp->th_flags & TH_RST) {
		fs_add_constchar(fs, "classification", "rst");
		fs_add_bool(fs, "success", 0);
	} else {
		fs_add_constchar(fs, "classification", "synack");
		fs_add_bool(fs, "success", 1);
	}
	fs_add_null(fs, "icmp_responder");
	fs_add_null(fs, "icmp_type");
	fs_add_null(fs, "icmp_code");
	fs_add_null(fs, "icmp_unreach_str");
}

static fielddef_t fields6[] = {
    {.name = "saddr6", .type = "string", .desc = "IPv6 source address"},
    {.name = "daddr6", .type = "string", .desc = "IPv6 destination address"},
    {.name = "sport", .type = "int", .desc = "TCP source port"},
    {.name = "dport", .type = "int", .desc = "TCP destination port"},
    {.name = "seqnum", .type = "int", .desc = "TCP sequence number"},
    {.name = "acknum", .type = "int", .desc = "TCP acknowledgement number"},
    {.name = "window", .type = "int", .desc = "TCP window"},
    {.name = "tcpopt_mss", .type = "int", .desc = "TCP MSS option"},
    {.name = "tcpopt_wscale", .type = "int", .desc = "TCP Window scale option"},
    {.name = "tcpopt_sack_perm", .type = "int", .desc = "TCP SACK permitted option"},
    {.name = "tcpopt_ts_val", .type = "int", .desc = "TCP timestamp option value"},
    {.name = "tcpopt_ts_ecr", .type = "int", .desc = "TCP timestamp option echo reply"},
    CLASSIFICATION_SUCCESS_FIELDSET_FIELDS,
    ICMP_FIELDSET_FIELDS,
};

probe_module_t module_tcp_synscan6 = {
    .name = "tcp_synscan6",
    .pcap_filter = "(ip6[6] == 6 && (ip6[53] & 0x12 != 0 || ip6[53] == 0x14))",
    .pcap_snaplen = 128,
    .port_args = 1,
    .global_initialize = &synscan6_global_initialize,
    .prepare_packet = NULL,
    .make_packet = NULL,
    .print_packet = &synscan6_print_packet,
    .validate_packet = NULL,
    .process_packet = NULL,
    .close = NULL,
    .helptext =
	"IPv6 TCP SYN scan probe module. Same options as tcp_synscan but for IPv6.",
    .output_type = OUTPUT_TYPE_STATIC,
    .fields = fields6,
    .numfields = sizeof(fields6) / sizeof(fields6[0]),
    .validate_packet6 = &synscan6_validate_packet,
    .process_packet6 = &synscan6_process_packet,
    .prepare_packet6 = &synscan6_prepare_packet,
    .make_packet6 = &synscan6_make_packet,
};
