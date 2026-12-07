#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>

#include <arpa/inet.h>

#include "wakupator/utils/utils.h"

#include <errno.h>
#include <stdlib.h>
#include <time.h>
#include <asm-generic/errno.h>
#include <net/if_arp.h>

int init_ip_socket(const char *ip, const int port, const int sock_type, const int protocol, struct sockaddr_storage* store_addr_info, int* sockaddr_size)
{
    const int opt = 1;
    const int af = (strchr(ip, ':') != NULL) ? AF_INET6 : AF_INET;

    //Clear storeAddrInfo struct
    memset(store_addr_info, 0, sizeof(struct sockaddr_storage));

    // Create the socket
    const int sock = socket(af, sock_type, protocol);

    if (sock == -1) {
        return -1;
    }

    // To avoid bind: Address already in use
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (af == AF_INET) {
        // IPv4
        struct sockaddr_in* in = (struct sockaddr_in*) store_addr_info;
        in->sin_family = AF_INET;
        in->sin_port = htons(port);
        memset(&in->sin_zero, 0, sizeof(in->sin_zero));
        if (inet_pton(AF_INET, ip, &(in->sin_addr)) != 1) {
            close(sock);
            return -1;
        }
        *sockaddr_size = sizeof(struct sockaddr_in);

    } else {
        // IPv6
        struct sockaddr_in6 *in6 = (struct sockaddr_in6*) store_addr_info;
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(port);
        in6->sin6_flowinfo = 0;
        in6->sin6_scope_id = 0;
        if(inet_pton(AF_INET6, ip, &(in6->sin6_addr)) != 1) {
            close(sock);
            return -1;
        }
        *sockaddr_size = sizeof(struct sockaddr_in6);
    }

    return sock;
}

// Read l4 port started on l4_off bytes
static int read_l4_ports(const unsigned char *buf, ssize_t size, size_t l4_off, uint16_t *src_port, uint16_t *dst_port)
{
    if ((size_t)size < l4_off + 4)
        return -1;

    *src_port = (uint16_t)((buf[l4_off] << 8) | buf[l4_off + 1]);
    *dst_port = (uint16_t)((buf[l4_off + 2] << 8) | buf[l4_off + 3]);
    return 0;
}


/**
 * Write L3 packet header information into an ASCII format
 * @return Heap allocated buffer
 */
__attribute__((warn_unused_result))
const char* print_ip_packet_info(const unsigned char *packet_buffer, const ssize_t packet_size)
{

    const size_t msg_size = 512;
    char* message = (char*) malloc(msg_size * sizeof (const char));

    if (!message)
        return NULL;

    char src_ip_str[INET6_ADDRSTRLEN+2] = {0};
    char dst_ip_str[INET6_ADDRSTRLEN+2] = {0};
    uint16_t dst_port = 0;
    uint16_t src_port = 0;

    const uint16_t ether_type = (uint16_t)((packet_buffer[12] << 8) | packet_buffer[13]);

    if (ether_type == ETH_P_IP)
    {
        if (packet_size < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))) {
            snprintf(message, msg_size, "IPv4 packet too small (%zd bytes)\n", packet_size);
            return message;
        }

        struct iphdr ip4;
        memcpy(&ip4, packet_buffer + sizeof(struct ethhdr), sizeof(ip4));

        const size_t ip_hlen = (size_t)ip4.ihl * 4;

        if (ip_hlen < sizeof(struct iphdr)) {
            snprintf(message, msg_size, "Invalid IPv4 header length\n");
            return message;
        }

        inet_ntop(AF_INET, &ip4.saddr, src_ip_str, sizeof(src_ip_str));
        inet_ntop(AF_INET, &ip4.daddr, dst_ip_str, sizeof(dst_ip_str));

        const int is_first_fragment = (ntohs(ip4.frag_off) & 0x1FFF) == 0;

        if (is_first_fragment && (ip4.protocol == IPPROTO_TCP || ip4.protocol == IPPROTO_UDP))
            (void)read_l4_ports(packet_buffer, packet_size,
                                sizeof(struct ethhdr) + ip_hlen, &src_port, &dst_port);

    }
    else if (ether_type == ETH_P_IPV6)
    {
        if (packet_size < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct ip6_hdr))) {
            snprintf(message, msg_size, "IPv6 packet too small (%zd bytes)", packet_size);
            return message;
        }

        struct ip6_hdr ip6;
        memcpy(&ip6, packet_buffer + sizeof(struct ethhdr), sizeof(ip6));

        char tmp_ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ip6.ip6_src, tmp_ip, sizeof(tmp_ip));
        snprintf(src_ip_str, sizeof(src_ip_str), "[%s]", tmp_ip);
        inet_ntop(AF_INET6, &ip6.ip6_dst, tmp_ip, sizeof(tmp_ip));
        snprintf(dst_ip_str, sizeof(dst_ip_str), "[%s]", tmp_ip);

        // TODO: handle ext headers (hop-by-hop, routing, fragment...)
        if (ip6.ip6_nxt == IPPROTO_TCP || ip6.ip6_nxt == IPPROTO_UDP) {
            read_l4_ports(packet_buffer, packet_size,sizeof(struct ethhdr) + sizeof(struct ip6_hdr), &src_port, &dst_port);
        }
    }
    else
    {
        snprintf(message, msg_size, "Not an IP packet (ethertype 0x%04x)", ether_type);
        return message;
    }

    snprintf(message, msg_size, "From %s:%u to %s:%u", src_ip_str, src_port, dst_ip_str, dst_port);

    return message;

}

void format_duration_hms(uint64_t seconds, char *buf, const size_t buf_size)
{

    const unsigned long weeks = seconds / 604800;
    seconds %= 604800;
    const unsigned long days  = seconds / 86400;
    seconds %= 86400;
    const unsigned long hours = seconds / 3600;
    seconds %= 3600;
    const unsigned long mins  = seconds / 60;
    const unsigned long secs  = seconds % 60;

    if (weeks)
        snprintf(buf, buf_size, "%luw %lud %luh %lum %lus",
                 weeks, days, hours, mins, secs);
    else if (days)
        snprintf(buf, buf_size, "%lud %luh %lum %lus",
                 days, hours, mins, secs);
    else if (hours)
        snprintf(buf, buf_size, "%luh %lum %lus",
                 hours, mins, secs);
    else if (mins)
        snprintf(buf, buf_size, "%lum %lus",
                 mins, secs);
    else
        snprintf(buf, buf_size, "%lus", secs);
}
static uint16_t read_be16(const unsigned char *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

static void print_mac(const unsigned char *mac, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        printf("%s%02x", i ? ":" : "", mac[i]);
}

static void print_ipv4(const unsigned char *ip)
{
    printf("%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void print_arp_info(const unsigned char *buf, const size_t buf_size)
{
    const unsigned char *p = (const unsigned char *)buf;

    if (!p || buf_size < 14)
        return;

    uint16_t ether_type = read_be16(p + 12);
    size_t offset = 14;

    // VLAN 802.1Q / QinQ
    while ((ether_type == 0x8100 || ether_type == 0x88a8) &&
           buf_size >= offset + 4) {
        ether_type = read_be16(p + offset + 2);
        offset += 4;
           }

    if (ether_type != ETH_P_ARP || buf_size < offset + 8)
        return;

    const unsigned char *arp = p + offset;

    uint16_t htype = read_be16(arp);
    uint16_t ptype = read_be16(arp + 2);
    uint8_t hlen = arp[4];
    uint8_t plen = arp[5];
    uint16_t opcode = read_be16(arp + 6);

    size_t arpSize = 8u + 2u * ((size_t)hlen + plen);

    if (buf_size < offset + arpSize ||
        htype != ARPHRD_ETHER || hlen != 6 ||
        ptype != ETH_P_IP || plen != 4)
        return;

    const unsigned char *sha = arp + 8;
    const unsigned char *spa = sha + hlen;
    const unsigned char *tha = spa + plen;
    const unsigned char *tpa = tha + hlen;

    // Ethernet
    printf("ETH ");
    print_mac(p + 6, 6);
    printf(" -> ");
    print_mac(p, 6);

    // ARP
    printf(" | ARP %s: ",
           opcode == ARPOP_REQUEST ? "REQ" :
           opcode == ARPOP_REPLY   ? "REP" : "???");

    print_mac(sha, 6);
    printf(" / ");
    print_ipv4(spa);

    printf(" -> ");
    print_mac(tha, 6);
    printf(" / ");
    print_ipv4(tpa);

    printf("\n");
}

int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}