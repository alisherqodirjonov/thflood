#ifndef INIT_H
#define INIT_H

#include "args.h"
#include <linux/if_packet.h>

#define BLOCK_SIZE (1024 * 1024 * 2)  // 2MB blocks
#define FRAME_SIZE 2048                // Frame size
#define BLOCK_NR 64                    // Number of blocks
#define FRAME_NR ((BLOCK_SIZE * BLOCK_NR) / FRAME_SIZE)

typedef struct {
    int fd;
    void *ring;
    struct tpacket_req req;
    struct sockaddr_ll sll;
    unsigned int frame_num;
    unsigned int frame_offset;
} PacketRing;

typedef struct {
    PacketRing tx_ring;
    PacketRing rx_ring;
    Config *conf;
    volatile int running;
} RingContext;

int init_rings(Config *conf, RingContext *ctx);
void cleanup_rings(RingContext *ctx);
int setup_iptables_rule(const char *interface);
int remove_iptables_rule(const char *interface);
int get_interface_info(Config *conf);

#endif