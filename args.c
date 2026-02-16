#include "args.h"
#include "help.h"
#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>

// parse mac in format aa:bb:cc:dd:ee:ff or aabbccddeeff
static int parse_mac(const char *s, uint8_t mac[6]) {
    unsigned int b[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (int i = 0; i < 6; ++i) mac[i] = (uint8_t)b[i];
        return 0;
    }
    // try without separators
    if (strlen(s) == 12) {
        for (int i = 0; i < 6; ++i) {
            char tmp[3] = { s[i*2], s[i*2+1], '\0' };
            unsigned int v;
            if (sscanf(tmp, "%x", &v) != 1) return -1;
            mac[i] = (uint8_t)v;
        }
        return 0;
    }
    return -1;
}

void parse_arguments(int argc, char **argv, Config *conf) {
    int c;
    // Pre-scan argv for special combined mode flag "-thf" and remove it
    for (int i = 1; i < argc; ++i) {
        if (argv[i] && strcmp(argv[i], "-thf") == 0) {
            conf->mode = 4; // thf (tcp handshake flood)
            // remove this argv entry so getopt won't interpret it as -t (which requires an argument)
            for (int j = i; j < argc - 1; ++j) argv[j] = argv[j + 1];
            argv[argc - 1] = NULL;
            argc -= 1;
            i -= 1; // re-evaluate current index after shift
        }
    }
    
    static struct option long_options[] = {
        {"pps", required_argument, 0, 'P'},
        {"port", required_argument, 0, 'p'},
        {"interface", required_argument, 0, 'i'},
        {"src-mac", required_argument, 0, 'M'},
        {"dst-mac", required_argument, 0, 'D'},
        {"icmp", no_argument, 0, '1'},
        {"udp", no_argument, 0, '2'},
        {"tcp", no_argument, 0, '3'},
        {"syn", no_argument, 0, 'S'},
        {"target", required_argument, 0, 't'},
        {"cores", required_argument, 0, 'c'},
        {"rand-source", no_argument, 0, 'r'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };

    while ((c = getopt_long(argc, argv, "i:t:c:p:P:M:D:123SFrh", long_options, NULL)) != -1) {
        switch (c) {
            case 'i': strncpy(conf->interface, optarg, 15); conf->interface[15] = '\0'; break;
            case 't': strncpy(conf->dst_ip, optarg, 15); conf->dst_ip[15] = '\0'; break;
            case 'c': conf->cores = atoi(optarg); break;
            case 'p': conf->dst_port = (uint16_t)atoi(optarg); break;
            case 'P': conf->pps_limit = strtoull(optarg, NULL, 10); break;
            case '1': conf->mode = 1; break;
            case '2': conf->mode = 2; break;
            case '3': conf->mode = 3; break;
            case 'S': conf->syn = true; break;
            case 'F': conf->fin = true; break;
            case 'r': conf->rand_source = true; break;
            case 'M': /* src-mac */ if (parse_mac(optarg, conf->src_mac) != 0) {
                           fprintf(stderr, "Invalid src-mac '%s'\n", optarg); exit(1);} break;
            case 'D': /* dst-mac */ if (parse_mac(optarg, conf->dst_mac) != 0) {
                           fprintf(stderr, "Invalid dst-mac '%s'\n", optarg); exit(1);} break;
            case 'h': print_help(); exit(0);
            default: exit(1);
        }
    }
    
    // Basic validation
    if (strlen(conf->interface) == 0 || strlen(conf->dst_ip) == 0) {
        fprintf(stderr, "Error: Interface and Target are required.\n");
        print_usage();
        exit(1);
    }
    
    if (conf->mode == 4 && conf->dst_port == 0) {
        fprintf(stderr, "Error: Port is required for THF mode.\n");
        exit(1);
    }
}