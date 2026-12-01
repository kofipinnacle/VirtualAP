/* Load the embedded TC program and attach it to client ingress on ap0.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "ttl_tc.h"

#include <errno.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <unistd.h>

#include "core/core.h"
#include "virtualap.h"

#include "ttl_tc_insns.h"

#define TC_BIN "/system/bin/tc"
#define TC_PREF "49152"
#define TC_NAME "virtualap_ttl"
#define TC_HANDLE 0x564150U

static int netlink_send(struct nlmsghdr *msg) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0)
    return -1;
  int result = -1;
  struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
  if (sendto(fd, msg, msg->nlmsg_len, 0, (struct sockaddr *)&kernel,
             sizeof(kernel)) >= 0) {
    char reply[4096];
    ssize_t count = recv(fd, reply, sizeof(reply), 0);
    if (count >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
      struct nlmsghdr *ack = (struct nlmsghdr *)reply;
      if (ack->nlmsg_type == NLMSG_ERROR)
        result = ((struct nlmsgerr *)NLMSG_DATA(ack))->error;
    }
  }
  close(fd);
  return result;
}

static int bpf_call(enum bpf_cmd cmd, union bpf_attr *attr) {
  return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int load_program(int ttl) {
  if (ttl < 2 || ttl > 255)
    return -1;
  struct rlimit limit = {RLIM_INFINITY, RLIM_INFINITY};
  setrlimit(RLIMIT_MEMLOCK, &limit);
  struct bpf_insn insns[sizeof(ttl_tc_insns) / sizeof(ttl_tc_insns[0])];
  memcpy(insns, ttl_tc_insns, sizeof(insns));
  if (insns[TTL_TC_VALUE_INSN].code != (BPF_ALU64 | BPF_MOV | BPF_K) ||
      insns[TTL_TC_VALUE_INSN].imm != 65)
    return -1;
  insns[TTL_TC_VALUE_INSN].imm = ttl;
  static const char license[] = "GPL";
  union bpf_attr attr = {0};
  attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
  attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
  attr.insns = (uint64_t)(uintptr_t)insns;
  attr.license = (uint64_t)(uintptr_t)license;
  return bpf_call(BPF_PROG_LOAD, &attr);
}

bool ttl_tc_supported(void) {
  if (access(TC_BIN, X_OK) < 0)
    return false;
  int fd = load_program(65);
  if (fd < 0)
    return false;
  close(fd);
  return true;
}

bool ttl_tc_active(void) {
  const char *show[] = {TC_BIN, "filter", "show", "dev", AP_IFACE,
                        "ingress", NULL};
  char output[2048];
  return run_capture(show, output, sizeof(output)) == 0 &&
         strstr(output, "pref " TC_PREF " bpf") &&
         strstr(output, "handle 0x564150 " TC_NAME);
}

void ttl_tc_clear(void) {
  if (!ttl_tc_active())
    return;
  struct {
    struct nlmsghdr msg;
    struct tcmsg tc;
  } request = {0};
  request.msg.nlmsg_len = NLMSG_LENGTH(sizeof(request.tc));
  request.msg.nlmsg_type = RTM_DELTFILTER;
  request.msg.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  request.tc.tcm_family = AF_UNSPEC;
  request.tc.tcm_ifindex = (int)if_nametoindex(AP_IFACE);
  request.tc.tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS);
  request.tc.tcm_info = TC_H_MAKE(49152U << 16, htons(ETH_P_ALL));
  request.tc.tcm_handle = TC_HANDLE;
  netlink_send(&request.msg);
}

static int add_attr(void *buffer, size_t capacity, unsigned short kind,
                    const void *data, size_t len) {
  struct nlmsghdr *msg = buffer;
  size_t pos = NLMSG_ALIGN(msg->nlmsg_len);
  size_t space = RTA_SPACE(len);
  if (pos + space > capacity)
    return -1;
  struct rtattr *attr = (struct rtattr *)((char *)buffer + pos);
  attr->rta_type = kind;
  attr->rta_len = RTA_LENGTH(len);
  memcpy(RTA_DATA(attr), data, len);
  msg->nlmsg_len = pos + space;
  return 0;
}

static int add_clsact(void) {
  struct {
    struct nlmsghdr msg;
    struct tcmsg tc;
    char attrs[32];
  } request = {0};
  request.msg.nlmsg_len = NLMSG_LENGTH(sizeof(request.tc));
  request.msg.nlmsg_type = RTM_NEWQDISC;
  request.msg.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  request.tc.tcm_family = AF_UNSPEC;
  request.tc.tcm_ifindex = (int)if_nametoindex(AP_IFACE);
  request.tc.tcm_parent = TC_H_CLSACT;
  request.tc.tcm_handle = TC_H_MAKE(TC_H_CLSACT, 0);
  if (!request.tc.tcm_ifindex ||
      add_attr(&request, sizeof(request), TCA_KIND, "clsact",
               sizeof("clsact")) < 0)
    return -1;
  int result = netlink_send(&request.msg);
  return result == 0 || result == -EEXIST ? 0 : -1;
}

static int attach(int program) {
  struct {
    struct nlmsghdr msg;
    struct tcmsg tc;
    char attrs[256];
  } request = {0};
  struct nlmsghdr *msg = &request.msg;
  msg->nlmsg_len = NLMSG_LENGTH(sizeof(request.tc));
  msg->nlmsg_type = RTM_NEWTFILTER;
  msg->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  request.tc.tcm_family = AF_UNSPEC;
  request.tc.tcm_ifindex = (int)if_nametoindex(AP_IFACE);
  request.tc.tcm_parent = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS);
  request.tc.tcm_info = TC_H_MAKE(49152U << 16, htons(ETH_P_ALL));
  request.tc.tcm_handle = TC_HANDLE;
  if (!request.tc.tcm_ifindex ||
      add_attr(&request, sizeof(request), TCA_KIND, "bpf", sizeof("bpf")) < 0)
    return -1;
  size_t options_at = NLMSG_ALIGN(msg->nlmsg_len);
  struct rtattr *options = (struct rtattr *)((char *)msg + options_at);
  options->rta_type = TCA_OPTIONS;
  options->rta_len = RTA_LENGTH(0);
  msg->nlmsg_len = options_at + RTA_SPACE(0);
  unsigned int flags = TCA_BPF_FLAG_ACT_DIRECT;
  if (add_attr(&request, sizeof(request), TCA_BPF_FD, &program, sizeof(program)) < 0 ||
      add_attr(&request, sizeof(request), TCA_BPF_NAME, TC_NAME,
               sizeof(TC_NAME)) < 0 ||
      add_attr(&request, sizeof(request), TCA_BPF_FLAGS, &flags, sizeof(flags)) < 0)
    return -1;
  options->rta_len = (unsigned short)(msg->nlmsg_len - options_at);

  return netlink_send(msg);
}

int ttl_tc_apply(int ttl) {
  ttl_tc_clear();
  int fd = load_program(ttl);
  if (fd < 0)
    return -1;
  int result = add_clsact() == 0 ? attach(fd) : -1;
  close(fd);
  if (result == 0)
    return 0;
  return -1;
}
