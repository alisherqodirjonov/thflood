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
    int mode; // 0=RAW, 1=ICMP, 2=UDP, 3=TCP, 4=THF(tcp handshake flood)
    
    // TCP Specific
    bool syn;
    bool fin;
    uint32_t seq;
    uint16_t mss;
    uint16_t dst_port;
    
    // Network properties
    uint16_t mtu;
    uint8_t ttl;
    uint64_t pps_limit;
    int cores;
    
    // Payload
    char data[1400];
    bool bad_csum;
    
    // THF specific
    bool rand_source;
    
    // Runtime filled by init
    uint8_t gw_mac[6];
    uint32_t src_ip_int;
    uint32_t dst_ip_int;
    int ifindex;
} Config;

void parse_arguments(int argc, char **argv, Config *conf);

#endif