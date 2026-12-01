/* TC ingress on ap0 runs before the forwarding hop consumes one TTL.
 * Copyright (c) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>

#define SEC(name) __attribute__((section(name), used))

static long (*skb_load_bytes)(struct __sk_buff *, __u32, void *, __u32) =
    (void *)BPF_FUNC_skb_load_bytes;
static long (*skb_store_bytes)(struct __sk_buff *, __u32, const void *, __u32,
                               __u64) = (void *)BPF_FUNC_skb_store_bytes;

SEC("classifier")
int ttl_ingress(struct __sk_buff *skb) {
  unsigned char type[2], ip[12], checksum_bytes[2];
  volatile unsigned char configured_ttl = 65;
  unsigned char ttl = configured_ttl;
  unsigned int old_word, checksum, sum;

  if (skb_load_bytes(skb, 12, type, sizeof(type)) < 0)
    return TC_ACT_OK;
  if (type[0] == 0x08 && type[1] == 0x00) {
    if (skb_load_bytes(skb, 14, ip, sizeof(ip)) < 0 || (ip[0] >> 4) != 4)
      return TC_ACT_OK;
    old_word = (ip[8] << 8) | ip[9];
    checksum = (ip[10] << 8) | ip[11];
    sum = (~checksum & 0xffff) + (~old_word & 0xffff) +
          ((unsigned int)ttl << 8) + ip[9];
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    checksum = ~sum & 0xffff;
    checksum_bytes[0] = checksum >> 8;
    checksum_bytes[1] = checksum;
    if (skb_store_bytes(skb, 22, &ttl, 1, 0) < 0 ||
        skb_store_bytes(skb, 24, checksum_bytes, 2, 0) < 0)
      return TC_ACT_SHOT;
  } else if (type[0] == 0x86 && type[1] == 0xdd) {
    if (skb_load_bytes(skb, 14, ip, 1) < 0 || (ip[0] >> 4) != 6)
      return TC_ACT_OK;
    if (skb_store_bytes(skb, 21, &ttl, 1, 0) < 0)
      return TC_ACT_SHOT;
  }
  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
