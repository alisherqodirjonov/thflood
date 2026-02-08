#include "help.h"
#include <stdio.h>

void print_usage() {
    printf("Usage: mmap_tool -i <iface> -t <target_ip> [options]\n");
}

void print_help() {
    printf("\n=== MMAP Stateless Handshaker ===\n");
    print_usage();
    printf("\nModes:\n");
    printf("  -0, --raw-ip     Raw IP mode\n");
    printf("  -1, --icmp       ICMP mode\n");
    printf("  -2, --udp        UDP mode\n");
    printf("  -3, --tcp        TCP mode (default)\n");
    printf("\nTCP Flags:\n");
    printf("  -S, --syn        Set SYN flag\n");
    printf("  -F, --fin        Set FIN flag\n");
    printf("\nSettings:\n");
    printf("  --pps <num>      Limit packets per second\n");
    printf("  -c, --cores <n>  Number of cores (must be even for -th attack)\n");
    printf("\n");
}