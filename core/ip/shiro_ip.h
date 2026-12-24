#ifndef SHIRO_IP_H
#define SHIRO_IP_H

#include <stddef.h>
#include <stdint.h>

#include "shiro_status.h"

/* packets cross three boundaries: the utun family header, the wireguard
   padding and the masque capsule. these helpers are the one place that
   decides where an ip packet really ends and how its address text is read */

#define SHIRO_IP_MAX_PACKET 1600u

/* strict dotted quad or ipv6 literal, no zone, no leading or trailing text */
shiro_status shiro_ip_parse(const char *text, size_t text_len, uint8_t out[16], uint8_t *out_len);
shiro_status shiro_ipv4_parse(const char *text, size_t text_len, uint8_t out[4]);
shiro_status shiro_ipv6_parse(const char *text, size_t text_len, uint8_t out[16]);
int shiro_ip_format(const uint8_t *address, uint8_t address_len, char *out, size_t cap);

/* the length of the packet the ip header names. a wireguard data message is
   zero padded to a 16 byte boundary, and a capsule can carry a packet whose
   header is shorter than the buffer. anything that would read past len or
   claims a header shorter than the protocol allows is malformed */
shiro_status shiro_ip_trim(const uint8_t *packet, size_t len, size_t *out_len);

/* 1 for an ipv4 packet, 2 for ipv6, 0 for anything else */
int shiro_ip_version(const uint8_t *packet, size_t len);

#endif
