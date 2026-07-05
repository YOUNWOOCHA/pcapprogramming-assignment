/*
 * PCAP Programming Assignment
 * - TCP 패킷만 대상으로 진행 (UDP 무시)
 * - Ethernet Header: src mac / dst mac
 * - IP Header: src ip / dst ip
 * - TCP Header: src port / dst port
 * - HTTP Message (Application 계층 데이터) 출력
 *
 * 컴파일: gcc -o sniff_tcp_http sniff_tcp_http.c -lpcap
 * 실행:   sudo ./sniff_tcp_http <interface>
 *         (예: sudo ./sniff_tcp_http eth0)
 * 인터페이스 이름은 `ip -br address` 로 확인
 */

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);
void print_mac(const char *label, const u_char *addr);

int main(int argc, char *argv[]) {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";   /* TCP protocol 만을 대상으로 진행 (UDP는 무시) */
    bpf_u_int32 net = 0;
    const char *dev;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <interface>\n", argv[0]);
        fprintf(stderr, "  (인터페이스 이름은 'ip -br address' 로 확인하세요)\n");
        return 1;
    }
    dev = argv[1];

    /* Step 1: Open live pcap session on the given NIC, promiscuous mode on */
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
        return 2;
    }

    /* Step 2: Compile filter_exp into BPF pseudo-code and apply it */
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }

    printf("Listening on %s (tcp only)...\n", dev);

    /* Step 3: Capture packets, invoke got_packet() for each one */
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}

void print_mac(const char *label, const u_char *addr) {
    printf("%s: %02x:%02x:%02x:%02x:%02x:%02x\n", label,
           addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    /* ---- Ethernet Header ---- */
    struct ethheader *eth = (struct ethheader *)packet;

    /* 0x0800 = IP 패킷만 처리 */
    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    /* ---- IP Header ---- */
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
    int ip_header_len = ip->iph_ihl * 4;   /* IP header 실제 길이 (bytes) */

    /* TCP protocol(6) 만을 대상으로 진행 (UDP는 무시) */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    /* ---- TCP Header ---- */
    struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;  /* TCP header 실제 길이 (bytes) */

    printf("=========================================================\n");

    print_mac("Ethernet Src MAC", eth->ether_shost);
    print_mac("Ethernet Dst MAC", eth->ether_dhost);

    printf("IP  Src: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("IP  Dst: %s\n", inet_ntoa(ip->iph_destip));

    printf("TCP Src Port: %d\n", ntohs(tcp->th_sport));
    printf("TCP Dst Port: %d\n", ntohs(tcp->th_dport));

    /* ---- HTTP Message (Application 계층 데이터) ----
     * ip_header_len 과 tcp_header_len 을 이용해서
     * 전체 패킷 길이(ip->iph_len)에서 헤더들을 제외한 만큼이 payload(HTTP message) */
    int headers_len = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
    int ip_total_len = ntohs(ip->iph_len);
    int payload_len = ip_total_len - (ip_header_len + tcp_header_len);

    if (payload_len > 0) {
        const u_char *payload = packet + headers_len;
        printf("Payload Length: %d bytes\n", payload_len);
        printf("HTTP Message:\n");
        for (int i = 0; i < payload_len; i++) {
            putchar(isprint(payload[i]) ? payload[i] : '.');
        }
        printf("\n");
    } else {
        printf("(Application data 없음 - HTTP message 아님)\n");
    }
}
