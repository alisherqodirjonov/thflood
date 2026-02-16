#define _GNU_SOURCE
#include "args.h"
#include "help.h"
#include "init.h"
#include "thf.h"
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>

static RingContext *global_ctx = NULL;

void signal_handler(int sig) {
    if (global_ctx) {
        printf("\n\nCaught signal %d, shutting down...\n", sig);
        global_ctx->running = 0;
    }
}

int main(int argc, char **argv) {
    Config conf = {0};
    
    // Set Defaults
    conf.cores = 2;
    conf.ttl = 64;
    conf.mode = 4; // Default to THF
    conf.dst_port = 80;
    
    parse_arguments(argc, argv, &conf);
    
    const char *mode_name = "RAW";
    if (conf.mode == 1) mode_name = "ICMP";
    else if (conf.mode == 2) mode_name = "UDP";
    else if (conf.mode == 3) mode_name = "TCP";
    else if (conf.mode == 4) mode_name = "THF";
    
    // Only THF mode is implemented
    if (conf.mode != 4) {
        fprintf(stderr, "Error: Only THF mode is currently implemented\n");
        return 1;
    }
    
    // Get interface information
    if (get_interface_info(&conf) < 0) {
        fprintf(stderr, "Failed to get interface information\n");
        return 1;
    }
    
    printf("Configured on %s targeting %s:%d\n", conf.interface, conf.dst_ip, conf.dst_port);
    printf("Using %d cores for %s mode...\n", conf.cores, mode_name);
    if (conf.rand_source) {
        printf("Random source IP enabled\n");
    }
    if (conf.pps_limit > 0) {
        printf("Rate limit: %lu PPS\n", conf.pps_limit);
    }
    
    // Setup iptables to prevent kernel RST
    setup_iptables_rule(conf.interface);
    
    // Initialize rings
    RingContext ctx;
    if (init_rings(&conf, &ctx) < 0) {
        fprintf(stderr, "Failed to initialize packet rings\n");
        remove_iptables_rule(conf.interface);
        return 1;
    }
    
    global_ctx = &ctx;
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Spawn threads
    pthread_t sender_thread, responder_thread;
    
    printf("\nStarting threads...\n");
    if (global_ctx) {
        printf("=== Global Context Dump ===\n");
        printf("running: %d\n", global_ctx->running);
        
        printf("--- TX Ring ---\n");
        printf("fd: %d\n", global_ctx->tx_ring.fd);
        printf("ring: %p\n", global_ctx->tx_ring.ring);
        printf("frame_num: %u\n", global_ctx->tx_ring.frame_num);
        printf("frame_offset: %u\n", global_ctx->tx_ring.frame_offset);
        printf("req.tp_block_size: %u\n", global_ctx->tx_ring.req.tp_block_size);
        printf("req.tp_block_nr: %u\n", global_ctx->tx_ring.req.tp_block_nr);
        printf("req.tp_frame_size: %u\n", global_ctx->tx_ring.req.tp_frame_size);
        printf("req.tp_frame_nr: %u\n", global_ctx->tx_ring.req.tp_frame_nr);
        printf("sll.sll_family: %u\n", global_ctx->tx_ring.sll.sll_family);
        printf("sll.sll_protocol: 0x%x\n", ntohs(global_ctx->tx_ring.sll.sll_protocol));
        printf("sll.sll_ifindex: %d\n", global_ctx->tx_ring.sll.sll_ifindex);
        
        printf("--- RX Ring ---\n");
        printf("fd: %d\n", global_ctx->rx_ring.fd);
        printf("ring: %p\n", global_ctx->rx_ring.ring);
        printf("frame_num: %u\n", global_ctx->rx_ring.frame_num);
        printf("frame_offset: %u\n", global_ctx->rx_ring.frame_offset);
        printf("req.tp_block_size: %u\n", global_ctx->rx_ring.req.tp_block_size);
        printf("req.tp_block_nr: %u\n", global_ctx->rx_ring.req.tp_block_nr);
        printf("req.tp_frame_size: %u\n", global_ctx->rx_ring.req.tp_frame_size);
        printf("req.tp_frame_nr: %u\n", global_ctx->rx_ring.req.tp_frame_nr);
        
        if (global_ctx->conf) {
            printf("--- Config ---\n");
            printf("interface: %s\n", global_ctx->conf->interface);
            printf("src_mac: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   global_ctx->conf->src_mac[0], global_ctx->conf->src_mac[1], global_ctx->conf->src_mac[2],
                   global_ctx->conf->src_mac[3], global_ctx->conf->src_mac[4], global_ctx->conf->src_mac[5]);
            printf("dst_mac: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   global_ctx->conf->dst_mac[0], global_ctx->conf->dst_mac[1], global_ctx->conf->dst_mac[2],
                   global_ctx->conf->dst_mac[3], global_ctx->conf->dst_mac[4], global_ctx->conf->dst_mac[5]);
            printf("src_ip: %s\n", global_ctx->conf->src_ip);
            printf("dst_ip: %s\n", global_ctx->conf->dst_ip);
            printf("mode: %d\n", global_ctx->conf->mode);
            printf("syn: %d\n", global_ctx->conf->syn);
            printf("fin: %d\n", global_ctx->conf->fin);
            printf("seq: %u\n", global_ctx->conf->seq);
            printf("mss: %u\n", global_ctx->conf->mss);
            printf("dst_port: %u\n", global_ctx->conf->dst_port);
            printf("mtu: %u\n", global_ctx->conf->mtu);
            printf("ttl: %u\n", global_ctx->conf->ttl);
            printf("pps_limit: %lu\n", global_ctx->conf->pps_limit);
            printf("cores: %d\n", global_ctx->conf->cores);
            printf("data: %s\n", global_ctx->conf->data);
            printf("bad_csum: %d\n", global_ctx->conf->bad_csum);
            printf("rand_source: %d\n", global_ctx->conf->rand_source);
            printf("gw_mac: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   global_ctx->conf->gw_mac[0], global_ctx->conf->gw_mac[1], global_ctx->conf->gw_mac[2],
                   global_ctx->conf->gw_mac[3], global_ctx->conf->gw_mac[4], global_ctx->conf->gw_mac[5]);
            printf("src_ip_int: 0x%08x\n", global_ctx->conf->src_ip_int);
            printf("dst_ip_int: 0x%08x\n", global_ctx->conf->dst_ip_int);
            printf("ifindex: %d\n", global_ctx->conf->ifindex);
        }
        printf("===========================\n");
    }

    if (pthread_create(&sender_thread, NULL, syn_sender_thread, &ctx) != 0) {
        perror("pthread_create sender");
        cleanup_rings(&ctx);
        remove_iptables_rule(conf.interface);
        return 1;
    }
    
    if (pthread_create(&responder_thread, NULL, ack_responder_thread, &ctx) != 0) {
        perror("pthread_create responder");
        ctx.running = 0;
        pthread_join(sender_thread, NULL);
        cleanup_rings(&ctx);
        remove_iptables_rule(conf.interface);
        return 1;
    }
    
    printf("Press Ctrl+C to stop...\n\n");
    
    // Wait for threads
    pthread_join(sender_thread, NULL);
    pthread_join(responder_thread, NULL);
    
    // Cleanup
    cleanup_rings(&ctx);
    remove_iptables_rule(conf.interface);
    
    printf("\nCleanup complete\n");
    
    return 0;
}