#ifndef DNS_H
#define DNS_H

#include <arpa/inet.h>
#define MAX_ADDRS 64
#define MAX_ADDR_STR_LEN 1025

typedef struct{
    char addrs[MAX_ADDRS][MAX_ADDR_STR_LEN];
    int count;
}dns_results;

struct interface_addrs {
    char ipv4[INET_ADDRSTRLEN];
    char ipv6[INET6_ADDRSTRLEN];
    int has_ipv4;
    int has_ipv6;
};

int resolve_host(const char *host, dns_results *results);
int addr_exists(dns_results *results, const char *addr);
int resolve_interface(const char *if_name, struct interface_addrs *result);
int list_interfaces();

#endif