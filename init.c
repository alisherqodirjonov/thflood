#define _GNU_SOURCE
#include "init.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <errno.h>

// Get interface index, MAC address, IP address, and gateway MAC
int get_interface_info(Config *conf) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return -1;
    }
    
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, conf->interface, IFNAMSIZ - 1);
    
    // Get interface index
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("SIOCGIFINDEX");
        close(sock);
        return -1;
    }
    conf->ifindex = ifr.ifr_ifindex;
    
    // Get MAC address
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
        perror("SIOCGIFHWADDR");
        close(sock);
        return -1;
    }
    memcpy(conf->src_mac, ifr.ifr_hwaddr.sa_data, 6);
    
    // Get IP address
    if (ioctl(sock, SIOCGIFADDR, &ifr) < 0) {
        perror("SIOCGIFADDR");
        close(sock);
        return -1;
    }
    struct sockaddr_in *addr = (struct sockaddr_in *)&ifr.ifr_addr;
    strncpy(conf->src_ip, inet_ntoa(addr->sin_addr), 15);
    conf->src_ip_int = ntohl(addr->sin_addr.s_addr);
    
    close(sock);
    
    // Convert destination IP to integer
    struct in_addr dst_addr;
    if (inet_pton(AF_INET, conf->dst_ip, &dst_addr) != 1) {
        fprintf(stderr, "Invalid destination IP\n");
        return -1;
    }
    conf->dst_ip_int = ntohl(dst_addr.s_addr);
    
    // Get gateway MAC using ARP (simplified - assumes gateway is target or use destination MAC if provided)
    // For high-speed testing, user should provide --dst-mac
    // If not provided, we'll need to ARP for it
    if (conf->dst_mac[0] == 0 && conf->dst_mac[1] == 0 && 
        conf->dst_mac[2] == 0 && conf->dst_mac[3] == 0 && 
        conf->dst_mac[4] == 0 && conf->dst_mac[5] == 0) {
        
        // Try to get from ARP cache
        FILE *arp = fopen("/proc/net/arp", "r");
        if (arp) {
            char line[256];
            fgets(line, sizeof(line), arp); // skip header
            
            while (fgets(line, sizeof(line), arp)) {
                char ip[32], hw[32], dev[32];
                int type, flags;
                if (sscanf(line, "%s 0x%x 0x%x %s %*s %s", 
                          ip, &type, &flags, hw, dev) == 5) {
                    if (strcmp(ip, conf->dst_ip) == 0 && 
                        strcmp(dev, conf->interface) == 0) {
                        unsigned int mac[6];
                        if (sscanf(hw, "%x:%x:%x:%x:%x:%x",
                                  &mac[0], &mac[1], &mac[2], 
                                  &mac[3], &mac[4], &mac[5]) == 6) {
                            for (int i = 0; i < 6; i++)
                                conf->dst_mac[i] = mac[i];
                            break;
                        }
                    }
                }
            }
            fclose(arp);
        }
        
        // If still not found, print warning
        if (conf->dst_mac[0] == 0 && conf->dst_mac[1] == 0) {
            fprintf(stderr, "Warning: Could not determine destination MAC. Use --dst-mac option.\n");
            fprintf(stderr, "Using broadcast MAC as fallback (not recommended for performance)\n");
            memset(conf->dst_mac, 0xff, 6);
        }
    }
    
    printf("Interface: %s (index: %d)\n", conf->interface, conf->ifindex);
    printf("Source MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           conf->src_mac[0], conf->src_mac[1], conf->src_mac[2],
           conf->src_mac[3], conf->src_mac[4], conf->src_mac[5]);
    printf("Source IP: %s\n", conf->src_ip);
    printf("Dest MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           conf->dst_mac[0], conf->dst_mac[1], conf->dst_mac[2],
           conf->dst_mac[3], conf->dst_mac[4], conf->dst_mac[5]);
    
    return 0;
}

// Setup iptables rule to drop RST packets
int setup_iptables_rule(const char *interface) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "iptables -A OUTPUT -o %s -p tcp --tcp-flags RST RST -j DROP 2>/dev/null",
             interface);
    
    int ret = system(cmd);
    if (ret == 0) {
        printf("IPtables rule added to prevent kernel RST packets\n");
    } else {
        fprintf(stderr, "Warning: Could not add iptables rule (may need root)\n");
    }
    return ret;
}

// Remove iptables rule
int remove_iptables_rule(const char *interface) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "iptables -D OUTPUT -o %s -p tcp --tcp-flags RST RST -j DROP 2>/dev/null",
             interface);
    system(cmd);
    return 0;
}

static int setup_packet_ring(int fd, PacketRing *ring, int type) {
    memset(&ring->req, 0, sizeof(ring->req));
    ring->req.tp_block_size = BLOCK_SIZE;
    ring->req.tp_frame_size = FRAME_SIZE;
    ring->req.tp_block_nr = BLOCK_NR;
    ring->req.tp_frame_nr = FRAME_NR;
    
    if (setsockopt(fd, SOL_PACKET, type, &ring->req, sizeof(ring->req)) < 0) {
        perror("setsockopt packet ring");
        return -1;
    }
    
    return 0;
}

int init_rings(Config *conf, RingContext *ctx) {
    ctx->conf = conf;
    ctx->running = 1;
    
    // Create AF_PACKET socket
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("socket AF_PACKET");
        return -1;
    }
    
    // Set high priority
    int priority = 7;
    if (setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &priority, sizeof(priority)) < 0) {
        perror("setsockopt SO_PRIORITY");
    }

    // Enable PACKET_QDISC_BYPASS for maximum speed
    int qdisc_bypass = 1;
    if (setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &qdisc_bypass, sizeof(qdisc_bypass)) < 0) {
        fprintf(stderr, "setsockopt PACKET_QDISC_BYPASS failed (%d): %s\n", errno, strerror(errno));
    }

    // Set packet loss mode (must be set before ring creation)
    int loss = 1;
    if (setsockopt(fd, SOL_PACKET, PACKET_LOSS, &loss, sizeof(loss)) < 0) {
        fprintf(stderr, "setsockopt PACKET_LOSS: %s (%d)\n", strerror(errno), errno);
    }
    
    // Set TPACKET_V2 (Optional modernization)
    int ver = TPACKET_V2;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        perror("setsockopt PACKET_VERSION");
    }

    // Setup TX ring
    if (setup_packet_ring(fd, &ctx->tx_ring, PACKET_TX_RING) < 0) {
        close(fd);
        return -1;
    }
    
    // Setup RX ring
    if (setup_packet_ring(fd, &ctx->rx_ring, PACKET_RX_RING) < 0) {
        close(fd);
        return -1;
    }
    
    // Calculate total size for mmap
    size_t size = (BLOCK_SIZE * BLOCK_NR) * 2; // TX + RX
    
    // mmap the rings
    void *ring = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return -1;
    }
    
    ctx->tx_ring.ring = ring;
    ctx->rx_ring.ring = (uint8_t *)ring + (BLOCK_SIZE * BLOCK_NR);
    ctx->tx_ring.fd = fd;
    ctx->rx_ring.fd = fd;
    ctx->tx_ring.frame_num = 0;
    ctx->rx_ring.frame_num = 0;

    // Bind to interface
    memset(&ctx->tx_ring.sll, 0, sizeof(ctx->tx_ring.sll));
    ctx->tx_ring.sll.sll_family = AF_PACKET;
    ctx->tx_ring.sll.sll_protocol = htons(ETH_P_ALL);
    ctx->tx_ring.sll.sll_ifindex = conf->ifindex;
    
    if (bind(fd, (struct sockaddr *)&ctx->tx_ring.sll, sizeof(ctx->tx_ring.sll)) < 0) {
        perror("bind");
        munmap(ring, size);
        close(fd);
        return -1;
    }
    
    printf("TX/RX rings initialized: %d blocks, %d frames, %d bytes per frame\n",
           BLOCK_NR, FRAME_NR, FRAME_SIZE);
    
    return 0;
}

void cleanup_rings(RingContext *ctx) {
    if (ctx->tx_ring.ring) {
        size_t size = (BLOCK_SIZE * BLOCK_NR) * 2;
        munmap(ctx->tx_ring.ring, size);
    }
    if (ctx->tx_ring.fd >= 0) {
        close(ctx->tx_ring.fd);
    }
}