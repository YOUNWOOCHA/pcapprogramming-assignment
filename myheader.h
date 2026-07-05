#ifndef MYHEADER_H
#define MYHEADER_H

#include <sys/types.h>
#include <netinet/in.h>

#define ETHER_ADDR_LEN 6

/* Ethernet header */
struct ethheader {
    u_char  ether_dhost[ETHER_ADDR_LEN]; /* destination host address */
    u_char  ether_shost[ETHER_ADDR_LEN]; /* source host address */
    u_short ether_type;                  /* IP? ARP? RARP? etc */
};

/* IP Header */
struct ipheader {
    unsigned char      iph_ihl:4,       /* IP header length (in 32-bit words) */
                       iph_ver:4;       /* IP version */
    unsigned char      iph_tos;          /* Type of service */
    unsigned short int iph_len;          /* IP Packet total length (data + header) */
    unsigned short int iph_ident;        /* Identification */
    unsigned short int iph_flag:3,       /* Fragmentation flags */
                       iph_offset:13;   /* Flags offset */
    unsigned char      iph_ttl;          /* Time to Live */
    unsigned char      iph_protocol;     /* Protocol type (6=TCP, 17=UDP) */
    unsigned short int iph_chksum;       /* IP datagram checksum */
    struct  in_addr    iph_sourceip;     /* Source IP address */
    struct  in_addr    iph_destip;       /* Destination IP address */
};

/* TCP Header */
struct tcpheader {
    unsigned short int th_sport;   /* source port */
    unsigned short int th_dport;   /* destination port */
    unsigned int       th_seq;     /* sequence number */
    unsigned int       th_ack;     /* acknowledgement number */
    unsigned char      th_offx2;   /* data offset, rsvd */
#define TH_OFF(th)     (((th)->th_offx2 & 0xf0) >> 4)
    unsigned char      th_flags;
    unsigned short int th_win;     /* window */
    unsigned short int th_sum;     /* checksum */
    unsigned short int th_urp;     /* urgent pointer */
};

#endif
