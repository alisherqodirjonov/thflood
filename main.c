#include "args.h"
#include "help.h"
#include <stdio.h>

int main(int argc, char **argv) {
    Config conf = {0};
    
    // Set Defaults
    conf.cores = 2;
    conf.ttl = 64;
    conf.mode = 4; // Default to TCP
    
    parse_arguments(argc, argv, &conf);
    
    const char *mode_name = "RAW";
    if (conf.mode == 1) mode_name = "ICMP";
    else if (conf.mode == 2) mode_name = "UDP";
    else if (conf.mode == 3) mode_name = "TCP";
    else if (conf.mode == 4) mode_name = "THF";

    printf("Configured on %s targeting %s\n", conf.interface, conf.dst_ip);
    printf("Using %d cores for %s mode...\n", conf.cores, mode_name);

    // Next step: Initialize rings and spawn Threads
    // Thread A: sender_loop(&conf);
    // Thread B: receiver_loop(&conf);
    
    return 0;
}