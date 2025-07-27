#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <curl/curl.h>
#include <stdint.h>
#include <time.h>

#define ETHERNET_HEADER_SIZE 14
#define MAX_BUFFERED_PACKETS 25
#define POST_URL "http://localhost:8000/analyzer.php"

struct ip_header {
    unsigned char  ip_header_len : 4;
    unsigned char  ip_version : 4;
    unsigned char  ip_tos;
    unsigned short ip_total_length;
    unsigned short ip_id;
    unsigned short ip_frag_offset;
    unsigned char  ip_ttl;
    unsigned char  ip_protocol;
    unsigned short ip_checksum;
    struct in_addr ip_src;
    struct in_addr ip_dst;
};

struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    unsigned char data_offset_reserved;
    unsigned char flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_pointer;
};

typedef struct {
    char source_ip[INET_ADDRSTRLEN];
    char destination_ip[INET_ADDRSTRLEN];
    uint16_t dest_port;
} PacketInfo;

PacketInfo packet_buffer[MAX_BUFFERED_PACKETS];
int packet_count = 0;
time_t last_flush = 0;

void flush_packets_to_backend() {
    if (packet_count == 0) return;

    char json[8192];
    strcpy(json, "[");

    for (int i = 0; i < packet_count; i++) {
        char entry[256];
        snprintf(entry, sizeof(entry),
            "{\"source_ip\":\"%s\",\"destination_ip\":\"%s\",\"dest_port\":%u}%s",
            packet_buffer[i].source_ip,
            packet_buffer[i].destination_ip,
            packet_buffer[i].dest_port,
            (i == packet_count - 1) ? "" : ",");
        strcat(json, entry);
    }

    strcat(json, "]");

    // printf("\n[DEBUG] Posting %d packets to analyzer.php...\n", packet_count);
    // printf("[DEBUG] JSON Payload:\n%s\n", json);
    printf("\n\n===== Sending Packet Batch (%d packets) =====\n", packet_count);
for (int i = 0; i < packet_count; i++) {
    printf("[PACKET] %s → %s:%u\n",
           packet_buffer[i].source_ip,
           packet_buffer[i].destination_ip,
           packet_buffer[i].destination_port);
}
printf("[POST] Sending to analyzer.php ...\n");


    CURL *curl = curl_easy_init();
    if (curl) {
        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL, POST_URL);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, NULL);
        // curl_easy_setopt(curl, CURLOPT_WRITEDATA, stdout);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, NULL);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, stdout);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 1000L);

        CURLcode res = curl_easy_perform(curl);
        if (res != CURLE_OK) {
            fprintf(stderr, "\n[ERROR] libcurl: %s\n", curl_easy_strerror(res));
        } else {
            printf("\n[✓] POST success.\n");
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
    }

    packet_count = 0;
    last_flush = time(NULL);
}

void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data) {
    if (header->len < ETHERNET_HEADER_SIZE + sizeof(struct ip_header) + sizeof(struct tcp_header)) return;

    const struct ip_header *ip = (struct ip_header *)(pkt_data + ETHERNET_HEADER_SIZE);
    if (ip->ip_version != 4 || ip->ip_protocol != 6) return;

    const struct tcp_header *tcp = (struct tcp_header *)((u_char *)ip + ip->ip_header_len * 4);

    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip->ip_dst), dst_ip, INET_ADDRSTRLEN);
    uint16_t dst_port = ntohs(tcp->dst_port);

    printf("[PACKET] %s → %s:%u\n", src_ip, dst_ip, dst_port);

    if (packet_count < MAX_BUFFERED_PACKETS) {
        strcpy(packet_buffer[packet_count].source_ip, src_ip);
        strcpy(packet_buffer[packet_count].destination_ip, dst_ip);
        packet_buffer[packet_count].dest_port = dst_port;
        packet_count++;
    }

    if (packet_count >= MAX_BUFFERED_PACKETS || time(NULL) - last_flush >= 5) {
        flush_packets_to_backend();
    }
}

int main() {
    pcap_if_t *alldevs, *device;
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];

    curl_global_init(CURL_GLOBAL_ALL);

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "[ERROR] pcap_findalldevs: %s\n", errbuf);
        return 1;
    }

    int i = 0, choice = 0;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        printf("%d: %s", ++i, d->name);
        if (d->description)
            printf(" (%s)\n", d->description);
        else
            printf(" (No description)\n");
    }

    printf("\nSelect interface (1-%d): ", i);
    scanf("%d", &choice);
    if (choice < 1 || choice > i) {
        printf("[ERROR] Invalid interface selection.\n");
        return 2;
    }

    device = alldevs;
    for (i = 1; i < choice; i++) {
        device = device->next;
    }

    printf("Sniffing on: %s\n", device->name);

    handle = pcap_open_live(device->name, 65536, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "[ERROR] Could not open device: %s\n", errbuf);
        return 3;
    }

    struct bpf_program fp;
    char filter_exp[] = "ip and tcp";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "[ERROR] Filter compile failed: %s\n", pcap_geterr(handle));
        return 4;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "[ERROR] Filter set failed: %s\n", pcap_geterr(handle));
        return 5;
    }

    last_flush = time(NULL);
    printf("Capturing packets and sending to analyzer.php...\n");

    pcap_loop(handle, 0, packet_handler, NULL);

    flush_packets_to_backend();
    pcap_freecode(&fp);
    pcap_close(handle);
    pcap_freealldevs(alldevs);
    curl_global_cleanup();

    return 0;
}
