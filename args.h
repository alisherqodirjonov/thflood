// args.h
#ifndef ARGS_H
#define ARGS_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char interface[16];
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    char src_ip[16];
    char dst_ip[16];
    
    // Protocol selection
    int mode; // 0=RAW, 1=ICMP, 2=UDP, 3=TCP, 4=th(tcp handshake flood)
    
    // TCP Specific
    bool syn;
    bool fin;
    uint32_t seq;
    uint16_t mss;
    
    // Network properties
    uint16_t mtu;
    uint8_t ttl;
    uint64_t pps_limit;
    int cores;
    
    // Payload
    char data[1400];
    bool bad_csum;
} Config;

void parse_arguments(int argc, char **argv, Config *conf);

#endif