#include <errno.h>
#include <linux/genetlink.h>
#include <linux/taskstats.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct response {
    struct nlmsghdr header;
    char body[16384];
};

static const struct nlattr *attribute(const void *data, size_t len, unsigned type) {
    const char *at = data;
    while (len >= NLA_HDRLEN) {
        const struct nlattr *attr = (const void *)at;
        if (attr->nla_len < NLA_HDRLEN || attr->nla_len > len) break;
        if ((attr->nla_type & NLA_TYPE_MASK) == type) return attr;
        size_t step = NLA_ALIGN(attr->nla_len);
        if (step > len) break;
        at += step;
        len -= step;
    }
    return NULL;
}

static const void *payload(const struct nlattr *attr) {
    return (const char *)attr + NLA_HDRLEN;
}

// Each request uses one private socket and expects a single unicast reply.
static int request(int fd, unsigned family, unsigned cmd, unsigned key,
                   const void *value, size_t size, unsigned seq, struct response *reply) {
    struct {
        struct nlmsghdr header;
        struct genlmsghdr gen;
        struct nlattr attr;
        char value[GENL_NAMSIZ];
    } msg = {0};
    if (size > sizeof(msg.value)) return EINVAL;
    msg.header.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(NLA_HDRLEN + size);
    msg.header.nlmsg_type = family;
    msg.header.nlmsg_flags = NLM_F_REQUEST;
    msg.header.nlmsg_seq = seq;
    msg.gen.cmd = cmd;
    msg.gen.version = 1;
    msg.attr.nla_type = key;
    msg.attr.nla_len = NLA_HDRLEN + size;
    memcpy(msg.value, value, size);
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(fd, &msg, msg.header.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) < 0)
        return errno;
    struct sockaddr_nl peer = {0};
    socklen_t addrlen = sizeof(peer);
    ssize_t n = recvfrom(fd, reply, sizeof(*reply), MSG_TRUNC, (void *)&peer, &addrlen);
    if (n < 0) return errno;
    if ((size_t)n > sizeof(*reply) || n < NLMSG_HDRLEN || peer.nl_pid != 0 ||
        reply->header.nlmsg_seq != seq || reply->header.nlmsg_len > (size_t)n)
        return EPROTO;
    if (reply->header.nlmsg_type == NLMSG_ERROR) {
        int code;
        if (reply->header.nlmsg_len < NLMSG_HDRLEN + sizeof(code)) return EPROTO;
        memcpy(&code, reply->body, sizeof(code));
        return code < 0 ? -code : EPROTO;
    }
    if (reply->header.nlmsg_type != family || reply->header.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
        return EPROTO;
    return 0;
}

static const struct nlattr *reply_attribute(const struct response *r, unsigned key) {
    return attribute(r->body + GENL_HDRLEN, r->header.nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN, key);
}

static int query(int fd, uint32_t tid, uint64_t delays[4], unsigned *count) {
    struct response reply;
    int err = request(fd, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME,
                      TASKSTATS_GENL_NAME, sizeof(TASKSTATS_GENL_NAME), 1, &reply);
    if (err) return err;
    const struct nlattr *family = reply_attribute(&reply, CTRL_ATTR_FAMILY_ID);
    uint16_t id;
    if (!family || family->nla_len != NLA_HDRLEN + sizeof(id)) return EPROTO;
    memcpy(&id, payload(family), sizeof(id));
    err = request(fd, id, TASKSTATS_CMD_GET, TASKSTATS_CMD_ATTR_PID, &tid, sizeof(tid), 2, &reply);
    if (err) return err;
    const struct nlattr *group = reply_attribute(&reply, TASKSTATS_TYPE_AGGR_PID);
    if (!group) return ENODATA;
    const struct nlattr *stats = attribute(payload(group), group->nla_len - NLA_HDRLEN, TASKSTATS_TYPE_STATS);
    const struct nlattr *pid = attribute(payload(group), group->nla_len - NLA_HDRLEN, TASKSTATS_TYPE_PID);
    if (!stats || !pid || pid->nla_len != NLA_HDRLEN + sizeof(tid) ||
        memcmp(payload(pid), &tid, sizeof(tid))) return EPROTO;
    const size_t offsets[] = {
        offsetof(struct taskstats, cpu_delay_total), offsetof(struct taskstats, blkio_delay_total),
        offsetof(struct taskstats, swapin_delay_total), offsetof(struct taskstats, freepages_delay_total)
    };
    for (*count = 0; *count < 4; ++*count) {
        if (offsets[*count] + sizeof(uint64_t) > (size_t)(stats->nla_len - NLA_HDRLEN)) break;
        memcpy(&delays[*count], (const char *)payload(stats) + offsets[*count], sizeof(uint64_t));
    }
    return *count ? 0 : ENODATA;
}

int aidbg_task_delays(uint32_t tid, uint64_t delays[4], unsigned *count) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) return errno;
    struct timeval timeout = {.tv_usec = 200000};
    int err = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ?
        errno : query(fd, tid, delays, count);
    close(fd);
    return err;
}
