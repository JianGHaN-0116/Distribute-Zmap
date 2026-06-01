/*
 * ZMap Copyright 2013-2024 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include "recv.h"

#include <assert.h>

#include "../lib/includes.h"
#include "../lib/ipaddr.h"
#include "cachehash.h"
#include "../lib/util.h"
#include "../lib/logger.h"
#include "../lib/pbm.h"

#include <pthread.h>
#include <unistd.h>
#include <netinet/ip6.h>

#include "recv-internal.h"
#include "state.h"
#include "validate.h"
#include "fieldset.h"
#include "shard.h"
#include "expression.h"
#include "probe_modules/packet.h"
#include "probe_modules/probe_modules.h"
#include "output_modules/output_modules.h"

static u_char fake_eth_hdr[65535];
static uint8_t **seen = NULL;
static uint8_t **seen6 = NULL;
static cachehash *ch = NULL;

static void process_result(fieldset_t *fs, int is_repeat, int is_success, UNUSED const struct timespec ts)
{
	fieldset_t *o = NULL;
	if (!is_success && zconf.default_mode) {
		goto cleanup;
	}
	if (is_repeat && zconf.default_mode) {
		goto cleanup;
	}
	if (!evaluate_expression(zconf.filter.expression, fs)) {
		goto cleanup;
	}
	zrecv.filter_success++;
	o = translate_fieldset(fs, &zconf.fsconf.translation);
	if (zconf.output_module && zconf.output_module->process_ip) {
		zconf.output_module->process_ip(o);
	}
cleanup:
	fs_free(fs);
	free(o);
	if (zconf.output_module && zconf.output_module->update &&
	    !(zrecv.success_unique % zconf.output_module->update_interval)) {
		zconf.output_module->update(&zconf, &zsend, &zrecv);
	}
}

void handle_ipv4_packet(uint32_t buflen, const u_char *bytes,
			     const struct timespec ts)
{
	if ((sizeof(struct ip) + zconf.data_link_size) > buflen) {
		return;
	}
	struct ip *ip_hdr = (struct ip *)&bytes[zconf.data_link_size];
	uint32_t src_ip = ip_hdr->ip_src.s_addr;
	uint16_t src_port = 0;

	uint32_t len_ip_and_payload =
	    buflen - (zconf.send_ip_pkts ? 0 : sizeof(struct ether_header));
	if (ip_hdr->ip_p == IPPROTO_TCP) {
		struct tcphdr *tcp = get_tcp_header(ip_hdr, len_ip_and_payload);
		if (tcp) src_port = tcp->th_sport;
	} else if (ip_hdr->ip_p == IPPROTO_UDP) {
		struct udphdr *udp = get_udp_header(ip_hdr, len_ip_and_payload);
		if (udp) src_port = udp->uh_sport;
	}

	uint32_t validation[VALIDATE_BYTES / sizeof(uint32_t)];
	validate_gen(ip_hdr->ip_dst.s_addr, ip_hdr->ip_src.s_addr, src_port,
		     (uint8_t *)validation);

	if (!zconf.probe_module->validate_packet(
		ip_hdr, len_ip_and_payload, &src_ip, validation, zconf.ports)) {
		zrecv.validation_failed++;
		return;
	}
	zrecv.validation_passed++;

	int is_repeat = 0;
	if (zconf.dedup_method == DEDUP_METHOD_FULL) {
		is_repeat = pbm_check(seen, ntohl(src_ip));
	} else if (zconf.dedup_method == DEDUP_METHOD_WINDOW) {
		target_t t = {.ip_version = 4, .ip.v4 = src_ip, .port = src_port, .status = 0};
		if (cachehash_get(ch, &t, sizeof(target_t))) {
			is_repeat = 1;
		} else {
			cachehash_put(ch, &t, sizeof(target_t), (void *)1);
		}
	}
	if (ip_hdr->ip_off & IP_MF) {
		zrecv.ip_fragments++;
	}

	fieldset_t *fs = fs_new_fieldset(&zconf.fsconf.defs);
	fs_add_ip_fields(fs, ip_hdr);

	uint32_t pkt_len = buflen;
	if (zconf.send_ip_pkts) {
		static const uint32_t avail = sizeof(fake_eth_hdr) - sizeof(struct ether_header);
		assert(buflen > (uint32_t)zconf.data_link_size);
		pkt_len -= zconf.data_link_size;
		if (pkt_len > avail) pkt_len = avail;
		memcpy(&fake_eth_hdr[sizeof(struct ether_header)],
		       bytes + zconf.data_link_size, pkt_len);
		bytes = fake_eth_hdr;
		pkt_len += sizeof(struct ether_header);
	}
	zconf.probe_module->process_packet(bytes, pkt_len, fs, validation, ts);
	fs_add_system_fields(fs, is_repeat, zsend.complete, ts);
	int success_index = zconf.fsconf.success_index;
	assert(success_index < fs->len);
	int is_success = fs_get_uint64_by_index(fs, success_index);

	if (is_success) {
		zrecv.success_total++;
		if (!is_repeat) {
			zrecv.success_unique++;
			if (zconf.dedup_method == DEDUP_METHOD_FULL) {
				pbm_set(seen, ntohl(src_ip));
			}
		}
		if (zsend.complete) {
			zrecv.cooldown_total++;
			if (!is_repeat) zrecv.cooldown_unique++;
		}
	} else {
		zrecv.failure_total++;
	}
	if (zconf.fsconf.app_success_index >= 0) {
		int is_app = fs_get_uint64_by_index(fs, zconf.fsconf.app_success_index);
		if (is_app) {
			zrecv.app_success_total++;
			if (!is_repeat) zrecv.app_success_unique++;
		}
	}
	process_result(fs, is_repeat, is_success, ts);
}

void handle_ipv6_packet(uint32_t buflen, const u_char *bytes,
			     const struct timespec ts)
{
	if (buflen < sizeof(struct ether_header) + sizeof(struct ip6_hdr)) {
		return;
	}
	struct ether_header *eth = (struct ether_header *)bytes;
	if (ntohs(eth->ether_type) != ETHERTYPE_IPV6) {
		return;
	}
	struct ip6_hdr *ip6 = (struct ip6_hdr *)(bytes + sizeof(struct ether_header));
	uint16_t src_port = 0;

	if (ip6->ip6_nxt == IPPROTO_TCP) {
		struct tcphdr *tcp = (struct tcphdr *)(ip6 + 1);
		src_port = tcp->th_sport;
	} else if (ip6->ip6_nxt == IPPROTO_UDP) {
		struct udphdr *udp = (struct udphdr *)(ip6 + 1);
		src_port = udp->uh_sport;
	}

	uint32_t validation[VALIDATE_BYTES / sizeof(uint32_t)];
	uint32_t *src6 = (uint32_t *)&ip6->ip6_src;
	uint32_t *dst6 = (uint32_t *)&ip6->ip6_dst;
	validate_gen6(src6, dst6, src_port, (uint8_t *)validation);

	ipaddr6_t src_ip6;
	memcpy(src_ip6.addr8, &ip6->ip6_src, 16);

	struct probe_module *probe6 = zconf.probe_module6;
	if (!probe6 || !probe6->validate_packet6 ||
	    !probe6->validate_packet6(bytes, buflen, &src_ip6, validation, zconf.ports)) {
		zrecv.validation_failed++;
		return;
	}
	zrecv.validation_passed++;

	int is_repeat = 0;
	if (zconf.dedup_method == DEDUP_METHOD_FULL) {
		if (!seen6) seen6 = pbm_init();
		uint32_t hash = ipaddr_hash6(&src_ip6);
		is_repeat = pbm_check(seen6, hash);
	}

	fieldset_t *fs = fs_new_fieldset(&zconf.fsconf.defs);
	char addr_str[INET6_ADDRSTRLEN];
	fs_add_string(fs, "saddr6",
		strdup(inet_ntop(AF_INET6, &ip6->ip6_src, addr_str, sizeof(addr_str))), 1);
	fs_add_string(fs, "daddr6",
		strdup(inet_ntop(AF_INET6, &ip6->ip6_dst, addr_str, sizeof(addr_str))), 1);

	if (probe6 && probe6->process_packet6) {
		probe6->process_packet6(bytes, buflen, fs, validation, ts);
	}
	fs_add_system_fields(fs, is_repeat, zsend.complete, ts);
	int success_index = zconf.fsconf.success_index;
	assert(success_index < fs->len);
	int is_success = fs_get_uint64_by_index(fs, success_index);

	if (is_success) {
		zrecv.success_total++;
		if (!is_repeat) {
			zrecv.success_unique++;
			if (zconf.dedup_method == DEDUP_METHOD_FULL && seen6) {
				uint32_t hash = ipaddr_hash6(&src_ip6);
				pbm_set(seen6, hash);
			}
		}
		if (zsend.complete) {
			zrecv.cooldown_total++;
			if (!is_repeat) zrecv.cooldown_unique++;
		}
	} else {
		zrecv.failure_total++;
	}
	process_result(fs, is_repeat, is_success, ts);
}

void handle_packet(uint32_t buflen, const u_char *bytes,
		   const struct timespec ts)
{
	if (buflen < sizeof(struct ether_header)) {
		return;
	}
	struct ether_header *eth = (struct ether_header *)bytes;
	uint16_t ether_type = ntohs(eth->ether_type);

	if (ether_type == ETHERTYPE_IPV6) {
		handle_ipv6_packet(buflen, bytes, ts);
	} else {
		handle_ipv4_packet(buflen, bytes, ts);
	}
}

int recv_run(pthread_mutex_t *recv_ready_mutex)
{
	log_trace("recv", "recv thread started");
	log_debug("recv", "capturing responses on %s", zconf.iface);
	if (!zconf.dryrun) {
		recv_init();
	}
	if (zconf.send_ip_pkts) {
		struct ether_header *eth = (struct ether_header *)fake_eth_hdr;
		memset(fake_eth_hdr, 0, sizeof(fake_eth_hdr));
		eth->ether_type = htons(ETHERTYPE_IP);
	}
	if (zconf.dedup_method == DEDUP_METHOD_FULL) {
		seen = pbm_init();
	} else if (zconf.dedup_method == DEDUP_METHOD_WINDOW) {
		ch = cachehash_init(zconf.dedup_window_size, NULL);
	}
	if (zconf.default_mode) {
		log_info("recv", "duplicate responses will be excluded from output");
		log_info("recv", "unsuccessful responses will be excluded from output");
	} else {
		log_info("recv", "duplicate responses will be passed to the output module");
		log_info("recv", "unsuccessful responses will be passed to the output module");
	}
	pthread_mutex_lock(recv_ready_mutex);
	zconf.recv_ready = 1;
	pthread_mutex_unlock(recv_ready_mutex);
	zrecv.start = now();
	if (zconf.max_results == 0) {
		zconf.max_results = -1;
	}

	do {
		if (zconf.dryrun) {
			sleep(1);
		} else {
			recv_packets();
			if (zconf.max_results && zrecv.filter_success >= zconf.max_results) {
				break;
			}
		}
	} while (!(zsend.complete && (now() - zsend.finish > zconf.cooldown_secs)));
	zrecv.finish = now();
        zrecv.complete = 1;
        recv_cleanup();
        return EXIT_SUCCESS;
}
