#include "port_scanner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <pcap/pcap.h>

//Helper function, which calculates ip header checksum
unsigned short ip_checksum(unsigned short *buf, int len) {
    unsigned long sum = 0;

    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }

    if (len)
        sum += *(unsigned char *)buf;

    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);

    return (unsigned short)(~sum);
}

//Helper function, which calculates tcp header checksum for IPv4
unsigned short tcp_ipv4_checksum(struct iphdr *ip_header, struct tcphdr *tcp_header) {
    struct pseudo_header psh;

    psh.src_addr = ip_header->saddr;
    psh.dst_addr = ip_header->daddr;
    psh.zero = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(sizeof(struct tcphdr));

    int psize = sizeof(struct pseudo_header) + sizeof(struct tcphdr);

    char *pseudogram = malloc(psize);
    if (!pseudogram) {
        return 0;   
    }

    memcpy(pseudogram, &psh, sizeof(struct pseudo_header));
    memcpy(pseudogram + sizeof(struct pseudo_header), tcp_header, sizeof(struct tcphdr));

    unsigned short result = ip_checksum((unsigned short*)pseudogram, psize);

    free(pseudogram);
    return result;
}

//Helper function, which calculatec tcp header checksum for IPv6
unsigned short tcp_ipv6_checksum(struct in6_addr *src, struct in6_addr *dst, struct tcphdr *tcp, int tcp_len){
    struct {
        struct in6_addr src;
        struct in6_addr dst;
        uint32_t length;
        uint8_t zero[3];
        uint8_t next_header;
    } pseudo;

    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.src = *src;
    pseudo.dst = *dst;
    pseudo.length = htonl(tcp_len);
    pseudo.next_header = IPPROTO_TCP;

    int total_len = sizeof(pseudo) + tcp_len;

    char *buf = malloc(total_len);
    if (!buf)
        return 0;

    memcpy(buf, &pseudo, sizeof(pseudo));
    memcpy(buf + sizeof(pseudo), tcp, tcp_len);

    unsigned short result = ip_checksum((unsigned short *)buf, total_len);

    free(buf);
    return result;
}

int scan_tcp_ports_ipv4(int *ports, int port_count, const char *host_ip, const char *interface_ip, int timeout, const char *interface_name){
    //Create socket
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if(sock < 0){
        fprintf(stderr, "ERROR: Problem with opening socket.\n");
        return 1;
    }

    //Set options for the socket
    int one = 1;
    if(setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0){
        fprintf(stderr, "ERROR: Problem with setting socket options.\n");
        close(sock);
        return 1;
    }

    //Target setup
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;

    //Convert the IP from string to a binary form
    if(inet_pton(AF_INET, host_ip, &target.sin_addr) != 1){
        fprintf(stderr, "ERROR: Invalid IPv4 address %s\n", host_ip);
        close(sock);
        return 1;
    }

    //Create packet and headers
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *)packet;
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + sizeof(struct iphdr));

    //Fill in IP header
    ip_header->ihl = 5;
    ip_header->version = 4;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip_header->id = htons(10); //Random arbitrary number - must be filled, but doesn´t play any role while sending single packet
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->saddr = inet_addr(interface_ip);
    ip_header->daddr = target.sin_addr.s_addr;
    ip_header->check = 0; //Has to be set to 0, for the checksum calculation to work properly
    ip_header->check = ip_checksum((unsigned short *)ip_header, sizeof(struct iphdr));

    //Fill in TCP header
    tcp_header->source = htons(SRC_PORT);
    tcp_header->seq = htonl(0);
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;
    tcp_header->syn = 1;
    tcp_header->ack = 0;
    tcp_header->fin = 0;
    tcp_header->rst = 0;
    tcp_header->psh = 0;
    tcp_header->urg = 0;
    tcp_header->window = htons(65535);
    tcp_header->urg_ptr = 0;
    tcp_header->check = 0; //Same with IP, has to be filled with 0 before calculating checksum

    //Open pcap
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface_name, BUFSIZ, 1, timeout, errbuf);
    
    if (!handle) {
        fprintf(stderr, "ERROR: pcap_open_live failed: %s\n", errbuf);
        close(sock);
        return 1;
    }

    //Makes pcap nonblocking
    if (pcap_setnonblock(handle, 1, errbuf) == -1) {
        fprintf(stderr, "ERROR: pcap_setnonblock failed: %s\n", errbuf);
        pcap_close(handle);
        close(sock);
        return 1;
    }

    //Find link offset
    int link_type = pcap_datalink(handle);
    int link_offset;

    switch (link_type) {
        case DLT_EN10MB:
            link_offset = 14;
            break;
        case DLT_NULL:
        case DLT_LOOP:
            link_offset = 4;
            break;
        default:
            fprintf(stderr, "ERROR: Unsupported datalink type: %d\n", link_type);
            close(sock);
            pcap_close(handle);
            return 1;
    }

    //Compile and apply pcap filters
    struct bpf_program fp;
    char filter_exp[256];
    snprintf(filter_exp, sizeof(filter_exp), "tcp and src host %s", host_ip);
    
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1 || pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "ERROR: pcap_compile failed\n");
        close(sock);
        pcap_close(handle);
        return 1;
    }

    //Loop over every port
    for(int i = 0; i < port_count; i++) {
        int status = 0; // 0 = unknown, 1 = open, 2 = closed

        //In case a response packet is not received the firts time, SYN packet is sent a second time
        for (int attempt = 0; attempt < 2; attempt++) {
            //Set destination port, recalculates tcp checksum and sends packet
            tcp_header->dest = htons(ports[i]);
            tcp_header->check = 0;
            tcp_header->check = tcp_ipv4_checksum(ip_header, tcp_header);
            if (sendto(sock, packet, sizeof(packet), 0, (struct sockaddr *)&target, sizeof(target)) < 0) {
                continue;
            }

            int elapsed = 0;
            int wait_step = 10;

            while (elapsed < timeout) {

                //Try to capture a response packet
                struct pcap_pkthdr *header;
                const u_char *response;
                int res = pcap_next_ex(handle, &header, &response);
                
                //If packet is captured, parse IP and TCP headers from captured packet and extract source and destination ports
                if (res == 1) {

                    struct iphdr *ip_resp = (struct iphdr *)(response + link_offset);
                    struct tcphdr *tcp_resp = (struct tcphdr *)(response + link_offset + ip_resp->ihl * 4);

                    int src_port = ntohs(tcp_resp->source);
                    int dst_port = ntohs(tcp_resp->dest);

                    //Ignore if captured packet is not related
                    if (src_port != ports[i] || dst_port != SRC_PORT) {
                        continue;
                    }

                    //Check for syn-ack - port open or rst - port closed and exits loop
                    if (tcp_resp->syn && tcp_resp->ack) {
                        status = 1;
                        elapsed += timeout;
                        break;
                    } else if (tcp_resp->rst) {
                        status = 2;
                        elapsed += timeout;
                        break;
                    }
                }
                
                //If status is determined, stops loop
                if(status != 0){
                    break;
                }

                //Waits a few ms before checking again
                usleep(wait_step * 1000);
                elapsed += wait_step;
            }

            //If response packet was already captured, SYN packet does not need to be sent twice
            if (status != 0) {
                break;
            }
        }

        //Prints correct message based on status
        if (status == 1) {
            printf("%s %d tcp open\n", host_ip, ports[i]);
        } else if (status == 2) {
            printf("%s %d tcp closed\n", host_ip, ports[i]);
        } else {
            printf("%s %d tcp filtered\n", host_ip, ports[i]);
        }
    }

    //Closes pcap and socket before returning
    pcap_close(handle);
    close(sock);
    return 0;
}

int scan_udp_ports_ipv4(int *ports, int port_count, const char *host_ip, int timeout, const char *interface_name){
    //Create socket
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if(sock < 0){
        fprintf(stderr, "ERROR: problem with socket.\n");
        return 1;
    }

    //Set up target
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;

    //Convert the IP from string to a binary form
    if(inet_pton(AF_INET, host_ip, &target.sin_addr) != 1){
        fprintf(stderr, "ERROR:Invalid IPv4 address.\n");
        close(sock);
        return 1;
    }

    //Open pcap
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface_name, BUFSIZ, 1, timeout, errbuf);

    if(!handle){
        fprintf(stderr, "ERROR: pcap_opn_live failed");
        close(sock);
        return 1;
    }

    //Make pcap nonblocking
    if (pcap_setnonblock(handle, 1, errbuf) == -1) {
        fprintf(stderr, "ERROR: pcap_setnonblock failed: %s\n", errbuf);
        pcap_close(handle);
        close(sock);
        return 1;
    }

    //Find link offset
    int link_type = pcap_datalink(handle);
    int link_offset;

    switch (link_type) {
        case DLT_EN10MB:
            link_offset = 14;
            break;
        case DLT_NULL:
        case DLT_LOOP:
            link_offset = 4;
            break;
        default:
            pcap_close(handle);
            close(sock);
            return 1;
    }
    
    //Compile and apply pcap filters
    struct bpf_program fp;
    char filter_exp[256];
    snprintf(filter_exp, sizeof(filter_exp), "icmp and src host %s and icmp[0] == 3", host_ip);

    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1 || pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "ERROR: pcap_compile failed\n");
        close(sock);
        pcap_close(handle);
        return 1;
    }

    //Loop over every port
    for(int i = 0; i < port_count; i++){
        int status = 0; //0 = open|filtered, 1 = closed

        //Drain buffer
        struct pcap_pkthdr *hdr;
        const u_char *data;
        while (pcap_next_ex(handle, &hdr, &data) == 1);

        // Send UDP packet
        target.sin_port = htons(ports[i]);
        if (sendto(sock, "", 0, 0, (struct sockaddr *)&target, sizeof(target)) < 0) {
            continue;
        }

        int elapsed = 0;
        int wait_step = 10;

        while(elapsed < timeout){

            //Try to capture a response packet
            struct pcap_pkthdr *header;
            const u_char *response;
            int res = pcap_next_ex(handle, &header, &response);

            //If packet is captured, parse outer IP and check if this is an ICMP packet
            if (res == 1) {
                struct iphdr *ip = (struct iphdr *)(response + link_offset);
                if (ip->protocol == IPPROTO_ICMP) {

                    //Get ICMP header and check for "Destination unreachable - Port unreachable"
                    struct icmphdr *icmp = (struct icmphdr *)(response + link_offset + ip->ihl * 4);
                    if (icmp->type == 3 && icmp->code == 3) {

                        //Check, if this packet is the correct one
                        unsigned char *icmp_payload = (unsigned char *)icmp + sizeof(struct icmphdr);
                        struct iphdr *orig_ip = (struct iphdr *)icmp_payload;
                        struct udphdr *orig_udp = (struct udphdr *)(icmp_payload + orig_ip->ihl * 4);
                        int original_port = ntohs(orig_udp->dest);

                        if (original_port != ports[i]) {
                            continue;
                        }

                        if (orig_ip->daddr != target.sin_addr.s_addr) {
                            continue;
                        }

                        //Port closed
                        status = 1;
                        break;
                    }
                }
            }

            //Wait a few ms before checking again
            usleep(wait_step * 1000);
            elapsed += wait_step;
        }

        //Prints correct message based on status
        if (status == 1) {
            printf("%s %d udp closed\n", host_ip, ports[i]);
        } else {
            printf("%s %d udp open\n", host_ip, ports[i]);
        }
    }

    //Closes pcap and socket before returning
    pcap_close(handle);
    close(sock);
    return 0;
}

int scan_tcp_ports_ipv6(int *ports, int port_count, const char *host_ip, const char *interface_ip, int timeout, const char *interface_name){
    //Create socket
    printf("%s\n", interface_ip);
    int sock = socket(AF_INET6, SOCK_RAW, IPPROTO_TCP);
    if(sock < 0){
        fprintf(stderr, "ERROR: Problem with opening socket. \n");
        return 1;
    }

    //Set options for the socket
    if(setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, interface_name, strlen(interface_name)) < 0){
        fprintf(stderr, "ERROR: Problem with binding device. \n");
        close(sock);
        return 1;
    }

    //Set up target
    struct sockaddr_in6 target;
    memset(&target, 0, sizeof(target));
    target.sin6_family = AF_INET6;

    //Convert the host and interface IP from string to a binary form
    if(inet_pton(AF_INET6, host_ip, &target.sin6_addr) != 1){
        fprintf(stderr, "ERROR: Invalid IPv6 address %s\n", host_ip);
        close(sock);
        return 1;
    }

    struct in6_addr src_addr;
    if (inet_pton(AF_INET6, interface_ip, &src_addr) != 1) {
        fprintf(stderr, "ERROR: Invalid interface IPv6 address\n");
        close(sock);
        return 1;
    }

    // Handle link-local scope
    if (strncmp(host_ip, "fe80", 4) == 0) {
        target.sin6_scope_id = if_nametoindex(interface_name);
    }

    //Set TCP headers
    struct tcphdr tcp_header;
    memset(&tcp_header, 0, sizeof(tcp_header));

    tcp_header.source = htons(SRC_PORT);
    tcp_header.seq = htonl(0);
    tcp_header.doff = 5;
    tcp_header.syn = 1;
    tcp_header.window = htons(65535);

        //Open pcap
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface_name, BUFSIZ, 1, timeout, errbuf);
    
    if (!handle) {
        fprintf(stderr, "ERROR: pcap_open_live failed: %s\n", errbuf);
        close(sock);
        return 1;
    }

    //Makes pcap nonblocking
    if (pcap_setnonblock(handle, 1, errbuf) == -1) {
        fprintf(stderr, "ERROR: pcap_setnonblock failed: %s\n", errbuf);
        pcap_close(handle);
        close(sock);
        return 1;
    }

    //Find link offset
    int link_type = pcap_datalink(handle);
    int link_offset;

    switch (link_type) {
        case DLT_EN10MB:
            link_offset = 14;
            break;
        case DLT_NULL:
        case DLT_LOOP:
            link_offset = 4;
            break;
        default:
            fprintf(stderr, "ERROR: Unsupported datalink type: %d\n", link_type);
            close(sock);
            pcap_close(handle);
            return 1;
    }

    //Compile and apply pcap filters
    struct bpf_program fp;
    char filter_exp[256];
    snprintf(filter_exp, sizeof(filter_exp), "tcp and ip6 and src host %s", host_ip);

    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1 || pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "ERROR: pcap filter failed\n");
        pcap_close(handle);
        close(sock);
        return 1;
    }

    for(int i = 0; i < port_count; i++){
        int status = 0;  // 0 = unknown, 1 = open, 2 = closed

        for(int attempts = 0; attempts < 2; attempts ++){
            tcp_header.dest = htons(ports[i]);
            tcp_header.check = 0;
            tcp_header.check = tcp_ipv6_checksum(&src_addr, &target.sin6_addr, &tcp_header, sizeof(struct tcphdr));

            if (sendto(sock, &tcp_header, sizeof(tcp_header), 0, (struct sockaddr *)&target, sizeof(target)) < 0) {
                continue;
            }

            int elapsed = 0;
            int wait_step = 10;

            while(elapsed < timeout){

                struct pcap_pkthdr *header;
                const u_char *response;
                int res = pcap_next_ex(handle, &header, &response);

                if(res == 1){
                    struct ip6_hdr *ip6 = (struct ip6_hdr *)(response + link_offset);
                    
                    if(ip6->ip6_nxt != IPPROTO_TCP){
                        continue;
                    }
                    
                    struct tcphdr *tcp_resp = (struct tcphdr *)(response + link_offset + sizeof(struct ip6_hdr));

                    int src_port = ntohs(tcp_resp->source);
                    int dst_port = ntohs(tcp_resp->dest);

                    if(src_port != ports[i] || dst_port != SRC_PORT){
                        continue;
                    }

                    if (tcp_resp->syn && tcp_resp->ack) {
                        status = 1;
                        break;
                    }

                    else if(tcp_resp->rst){
                        status = 2;
                        break;
                    }
                }

                usleep(wait_step * 1000);
                elapsed += wait_step;
            }

            if(status != 0){
                break;
            }

        }

    //Prints correct message based on status
    if (status == 1) {
        printf("%s %d tcp open\n", host_ip, ports[i]);
    } else if (status == 2) {
        printf("%s %d tcp closed\n", host_ip, ports[i]);
    } else {
        printf("%s %d tcp filtered\n", host_ip, ports[i]);
    }
    }

    pcap_close(handle);
    close(sock);

    return 0;
}

int scan_udp_ports_ipv6(int *ports, int port_count, const char *host_ip, int timeout, const char *interface_name){
    // Create socket
    int sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (sock < 0) {
        fprintf(stderr, "ERROR: problem with socket.\n");
        return 1;
    }

    // Bind to interface (important for IPv6)
    if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, interface_name, strlen(interface_name)) < 0) {
        fprintf(stderr, "ERROR: Problem with binding device.\n");
        close(sock);
        return 1;
    }

    //Target setup
    struct sockaddr_in6 target;
    memset(&target, 0, sizeof(target));
    target.sin6_family = AF_INET6;

    //Convert the IP from string to a binary form
    if (inet_pton(AF_INET6, host_ip, &target.sin6_addr) != 1) {
        fprintf(stderr, "ERROR: Invalid IPv6 address.\n");
        close(sock);
        return 1;
    }

    // Handle link-local scope
    if (strncmp(host_ip, "fe80", 4) == 0) {
        target.sin6_scope_id = if_nametoindex(interface_name);
    }

    // Open pcap
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(interface_name, BUFSIZ, 1, timeout, errbuf);

    if (!handle) {
        fprintf(stderr, "ERROR: pcap_open_live failed\n");
        close(sock);
        return 1;
    }

    //Make pcap nonblocking
    if (pcap_setnonblock(handle, 1, errbuf) == -1) {
        fprintf(stderr, "ERROR: pcap_setnonblock failed\n");
        pcap_close(handle);
        close(sock);
        return 1;
    }

    // Link offset
    int link_type = pcap_datalink(handle);
    int link_offset;

    switch (link_type) {
        case DLT_EN10MB:
            link_offset = 14;
            break;
        case DLT_NULL:
        case DLT_LOOP:
            link_offset = 4;
            break;
        default:
            pcap_close(handle);
            close(sock);
            return 1;
    }

    //Compile and apply pcap filters
    struct bpf_program fp;
    char filter_exp[256];
    snprintf(filter_exp, sizeof(filter_exp), "icmp6 and src host %s", host_ip);

    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1 || pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "ERROR: pcap filter failed\n");
        pcap_close(handle);
        close(sock);
        return 1;
    }

    // Loop over every port
    for (int i = 0; i < port_count; i++) {
        int status = 0; // 0 = open|filtered, 1 = closed

        // Drain buffer
        struct pcap_pkthdr *hdr;
        const u_char *data;
        while (pcap_next_ex(handle, &hdr, &data) == 1);

        // Send UDP packet
        target.sin6_port = htons(ports[i]);
        char payload = 0;

        if (sendto(sock, &payload, 1, 0, (struct sockaddr *)&target, sizeof(target)) < 0) {
            continue;
        }

        int elapsed = 0;
        int wait_step = 10;


        while (elapsed < timeout) {

            //Try to capture a response packet
            struct pcap_pkthdr *header;
            const u_char *response;
            int res = pcap_next_ex(handle, &header, &response);

            //If packet is captured, parse outer IP and check if the ip is an ICMP packet
            if (res == 1) {
                struct ip6_hdr *ip6 = (struct ip6_hdr *)(response + link_offset);
                if (ip6->ip6_nxt != IPPROTO_ICMPV6){
                    continue;
                }

                struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)(response + link_offset + sizeof(struct ip6_hdr));

                // Destination unreachable
                if (icmp6->icmp6_type == 1 && icmp6->icmp6_code == 4) {

                    // Extract original packet
                    unsigned char *payload = (unsigned char *)icmp6 + sizeof(struct icmp6_hdr);
                    struct ip6_hdr *orig_ip6 = (struct ip6_hdr *)payload;
                    struct udphdr *orig_udp = (struct udphdr *)(payload + sizeof(struct ip6_hdr));
                    int original_port = ntohs(orig_udp->dest);

                    if (original_port != ports[i]){
                        continue;
                    }

                    if (memcmp(&orig_ip6->ip6_dst, &target.sin6_addr, sizeof(struct in6_addr)) != 0){
                        continue;
                    }

                    // Port closed
                    status = 1;
                    break;
                }
            }

            //Wait a few ms before checking again
            usleep(wait_step * 1000);
            elapsed += wait_step;
        }

        // Output
        if (status == 1) {
            printf("%s %d udp closed\n", host_ip, ports[i]);
        } else {
            printf("%s %d udp open\n", host_ip, ports[i]);
        }
    }

    //Closes pcap and socket before returning
    pcap_close(handle);
    close(sock);
    return 0;
}