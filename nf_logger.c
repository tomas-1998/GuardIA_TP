#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <sys/socket.h>
#include <sys/types.h>

#include <sys/uio.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include <libnetfilter_log/libnetfilter_log.h>


/*
 * NFLOG Configuration
 */

#define NFLOG_GROUP 1
#define NFLOG_BUFFER_SIZE 131072
#define NFLOG_PREFIX "CLIENT-OUTBOUND"


/*
 * Global state
 */

static volatile sig_atomic_t running = 1;

static struct nflog_handle *nflog_handle = NULL;
static struct nflog_g_handle *nflog_group_handle = NULL;


/*
 * Signal handler
 */

static void handle_signal(int signo)
{
    (void)signo;
    running = 0;
}


/*
 * Protocol name parsing
 */

static const char *protocol_to_string(uint8_t protocol)
{
    switch (protocol) {

        case IPPROTO_TCP:
            return "TCP";

        case IPPROTO_UDP:
            return "UDP";

        case IPPROTO_ICMP:
            return "ICMP";

        case IPPROTO_IGMP:
            return "IGMP";

        default:
            return "OTHER";
    }
}


/*
 * Parse IPv4 packet supplied by libnetfilter_log
 *
 *
 * This function extracts from the packet the source IP, destination IP, protocol and destination port for TCP/UDP
 *
 * It does not drop or modify packets.
 */

static void inspect_ipv4_packet(
    const unsigned char *packet,
    int packet_len)
{
    if (packet == NULL || packet_len < (int)sizeof(struct iphdr)) {
        printf("[NFLOG] Packet too small for IPv4 header\n");
        return;
    }


    const struct iphdr *ip =
        (const struct iphdr *)packet;


    /*
     * Verify IPv4.
     */

    if (ip->version != 4) {
        printf("[NFLOG] Non-IPv4 packet received\n");
        return;
    }


    /*
     * Calculate IPv4 header length.
     *
     * ihl is measured in 32-bit words.
     */

    unsigned int ip_header_len = ip->ihl * 4;


    if (ip_header_len < sizeof(struct iphdr) ||
        packet_len < (int)ip_header_len) {

        printf("[NFLOG] Invalid IPv4 header length\n");
        return;
    }


    /*
     * Convert addresses to printable form.
     */

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    if (inet_ntop(
            AF_INET,
            &ip->saddr,
            src_ip,
            sizeof(src_ip)) == NULL) {

        strncpy(src_ip, "UNKNOWN", sizeof(src_ip));
        src_ip[sizeof(src_ip) - 1] = '\0';
    }


    if (inet_ntop(
            AF_INET,
            &ip->daddr,
            dst_ip,
            sizeof(dst_ip)) == NULL) {

        strncpy(dst_ip, "UNKNOWN", sizeof(dst_ip));
        dst_ip[sizeof(dst_ip) - 1] = '\0';
    }


    const char *protocol =
        protocol_to_string(ip->protocol);


    /*
     * TCP
     */

    if (ip->protocol == IPPROTO_TCP) {

        if (packet_len <
            (int)(ip_header_len + sizeof(struct tcphdr))) {

            printf(
                "[NFLOG] INVALID TCP PACKET "
                "%s -> %s\n",
                src_ip,
                dst_ip);

            return;
        }


        const struct tcphdr *tcp =
            (const struct tcphdr *)(packet + ip_header_len);


        uint16_t src_port =
            ntohs(tcp->source);

        uint16_t dst_port =
            ntohs(tcp->dest);


        printf(
            "[NFLOG] OUTBOUND "
            "src=%s:%u "
            "dst=%s:%u "
            "protocol=%s\n",
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol);

        return;
    }


    /*
     * UDP
     */

    if (ip->protocol == IPPROTO_UDP) {

        if (packet_len <
            (int)(ip_header_len + sizeof(struct udphdr))) {

            printf(
                "[NFLOG] INVALID UDP PACKET "
                "%s -> %s\n",
                src_ip,
                dst_ip);

            return;
        }


        const struct udphdr *udp =
            (const struct udphdr *)(packet + ip_header_len);


        uint16_t src_port =
            ntohs(udp->source);

        uint16_t dst_port =
            ntohs(udp->dest);


        printf(
            "[NFLOG] OUTBOUND "
            "src=%s:%u "
            "dst=%s:%u "
            "protocol=%s\n",
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            protocol);

        return;
    }


    /*
     * Other protocols
     */

    printf(
        "[NFLOG] OUTBOUND "
        "src=%s "
        "dst=%s "
        "protocol=%s (%u)\n",
        src_ip,
        dst_ip,
        protocol,
        ip->protocol);
}


/*
 * NFLOG callback function
 *
 * This function is responsible for receiving the NFLOG message and extracting the information it contains
 */

static int func_nflog_callback(
    struct nflog_g_handle *gh,
    struct nfgenmsg *nfmsg,
    struct nflog_data *nfa,
    void *data)
{
    (void)gh;
    (void)nfmsg;
    (void)data;


    /*
     * Retrieve NFLOG prefix
     */

    char *prefix =
        nflog_get_prefix(nfa);


    if (prefix != NULL) {

        printf(
            "\n[NFLOG] prefix=%s\n",
            prefix);
    }
    else {

        printf(
            "\n[NFLOG] prefix=<none>\n");
    }


    /*
     * Retrieve payload
     */

    char *payload = NULL;

    int payload_len =
        nflog_get_payload(
            nfa,
            &payload);


    if (payload_len <= 0 || payload == NULL) {

        printf(
            "[NFLOG] No packet payload available\n");

        return 0;
    }


    /*
     * Inspect IPv4 packet
     */

    inspect_ipv4_packet(
        (const unsigned char *)payload,
        payload_len);


    return 0;
}


/*
 * Start NFLOG
 */

static int start_nflog_logger(void)
{
    int fd;


    /*
     * Open NFLOG handle
     */

    nflog_handle = nflog_open();

    if (nflog_handle == NULL) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: nflog_open() failed\n");

        return -1;
    }


    printf(
        "[NFLOG] NFLOG handle opened\n");


    /*
     * Bind IPv4 protocol family
     */

    if (nflog_bind_pf(
            nflog_handle,
            AF_INET) < 0) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: "
            "nflog_bind_pf(AF_INET) failed\n");

        nflog_close(nflog_handle);
        nflog_handle = NULL;

        return -1;
    }


    printf(
        "[NFLOG] Bound to IPv4\n");


    /*
     * Bind NFLOG group 1
     *
     * This corresponds to --nflog-group 1 in iptables
     */

    nflog_group_handle =
        nflog_bind_group(
            nflog_handle,
            NFLOG_GROUP);


    if (nflog_group_handle == NULL) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: "
            "nflog_bind_group(%d) failed\n",
            NFLOG_GROUP);

        nflog_unbind_pf(
            nflog_handle,
            AF_INET);

        nflog_close(nflog_handle);
        nflog_handle = NULL;

        return -1;
    }


    printf(
        "[NFLOG] Bound to NFLOG group %d\n",
        NFLOG_GROUP);


    /*
     * Copy complete packet into userspace
     */

    if (nflog_set_mode(
            nflog_group_handle,
            NFULNL_COPY_PACKET,
            0xffff) < 0) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: "
            "nflog_set_mode() failed\n");

        nflog_unbind_group(
            nflog_group_handle);

        nflog_group_handle = NULL;

        nflog_unbind_pf(
            nflog_handle,
            AF_INET);

        nflog_close(nflog_handle);
        nflog_handle = NULL;

        return -1;
    }


    printf(
        "[NFLOG] Packet copy mode enabled\n");


    /*
     * Register callback function
     *
     * This function is responsible for telling libnetfilter_log to call the nflog_callback function when it receives a NFLOG packet in group 1
     */

    if (nflog_callback_register(
            nflog_group_handle,
            func_nflog_callback,
            NULL) < 0) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: "
            "nflog_callback_register() failed\n");

        nflog_unbind_group(
            nflog_group_handle);

        nflog_group_handle = NULL;

        nflog_unbind_pf(
            nflog_handle,
            AF_INET);

        nflog_close(nflog_handle);
        nflog_handle = NULL;

        return -1;
    }


    printf(
        "[NFLOG] Callback registered\n");


    /*
     * Obtain NFLOG file descriptor
     */

    fd =
        nflog_fd(nflog_handle);


    if (fd < 0) {

        fprintf(
            stderr,
            "[NFLOG] ERROR: "
            "nflog_fd() failed\n");

        nflog_unbind_group(
            nflog_group_handle);

        nflog_group_handle = NULL;

        nflog_unbind_pf(
            nflog_handle,
            AF_INET);

        nflog_close(nflog_handle);
        nflog_handle = NULL;

        return -1;
    }


    printf(
        "[NFLOG] File descriptor = %d\n",
        fd);


    printf(
        "[NFLOG] Listening on group %d...\n",
        NFLOG_GROUP);


    /*
     * Receive NFLOG messages
     */

    while (running) {

    	unsigned char buffer[NFLOG_BUFFER_SIZE];

    	struct iovec iov;
    	struct msghdr msg;

    	memset(&iov, 0, sizeof(iov));
    	memset(&msg, 0, sizeof(msg));

    	iov.iov_base = buffer;
    	iov.iov_len = sizeof(buffer);

    	msg.msg_iov = &iov;
    	msg.msg_iovlen = 1;
    	
 	/*
 	* Bytes received from the message
 	*/
    	ssize_t rv = recvmsg(fd, &msg, 0);

    	if (rv < 0) {

        	if (errno == EINTR)
            		continue;

        	perror("[NFLOG] recvmsg()");
        	break;
    	}

    	if (rv == 0)
        	continue;

    	if (msg.msg_flags & MSG_TRUNC) {

        	fprintf(
            		stderr,
            		"[NFLOG] WARNING: Netlink message was truncated "
            		"(received=%zd)\n",
            		rv);

        	continue;
    	}

    	int result =
        	nflog_handle_packet(
            		nflog_handle,
            		(char *)buffer,
            		(int)rv);

    	if (result < 0) {

        	fprintf(
            		stderr,
            		"[NFLOG] nflog_handle_packet() failed "
            		"(received=%zd, result=%d)\n",
            		rv,
            		result);

        	continue;
    	}
    }


    /*
     * NFLOG Cleanup
     */

    printf(
        "[NFLOG] Shutting down\n");


    if (nflog_group_handle != NULL) {

        nflog_unbind_group(
            nflog_group_handle);

        nflog_group_handle = NULL;
    }


    if (nflog_handle != NULL) {

        nflog_unbind_pf(
            nflog_handle,
            AF_INET);

        nflog_close(
            nflog_handle);

        nflog_handle = NULL;
    }


    return 0;
}


/*
 * Main
 */

int main(void)
{
    /*
     * Install signal handlers.
     */

    signal(
        SIGINT,
        handle_signal);

    signal(
        SIGTERM,
        handle_signal);


    printf(
        " NFLOG Client Outbound Logger\n");

    printf(
        " NFLOG group: %d\n",
        NFLOG_GROUP);

    printf(
        " Mode: IDS/logging only\n");


    /*
     * Start the NFLOG listener.
     */

    int result =
        start_nflog_logger();


    if (result != 0) {

        fprintf(
            stderr,
            "[NFLOG] Logger failed to start\n");

        return EXIT_FAILURE;
    }


    return EXIT_SUCCESS;
}
