#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define Sleep(ms) usleep((ms) * 1000)
#define WSACleanup()
#endif

#define C_RESET   "\x1b[0m"
#define C_BOLD    "\x1b[1m"
#define C_DIM     "\x1b[2m"
#define C_RED     "\x1b[38;5;203m"
#define C_GREEN   "\x1b[38;5;120m"
#define C_YELLOW  "\x1b[38;5;221m"
#define C_BLUE    "\x1b[38;5;111m"
#define C_CYAN    "\x1b[38;5;87m"
#define C_GRAY    "\x1b[38;5;245m"

#ifdef _WIN32
static void enable_vt_mode(void) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (!GetConsoleMode(h, &mode)) return;
    SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}
#endif

static void print_title_border(const char* title) {
    int border_length = 70;
    int title_length = (int)strlen(title);
    int padding = (border_length - title_length - 2) / 2;
    printf(C_CYAN);
    for (int i = 0; i < border_length; i++) printf("*");
    printf("\n*");
    for (int i = 0; i < padding; i++) printf(" ");
    printf(C_BOLD "%s" C_RESET C_CYAN, title);
    for (int i = 0; i < (border_length - title_length - padding - 2); i++) printf(" ");
    printf("*\n");
    for (int i = 0; i < border_length; i++) printf("*");
    printf(C_RESET "\n");
}

static volatile int       g_running   = 1;
static int                g_sent      = 0;
static int                g_received  = 0;
static unsigned           g_rtt_min   = 0xFFFFFFFF;
static unsigned           g_rtt_max   = 0;
static unsigned long long g_rtt_total = 0;
static char               g_target_host[256] = {0};
static char               g_target_ip[64]    = {0};
static int                g_stats_printed = 0;

static void print_stats(void) {
    if (g_stats_printed) return;
    g_stats_printed = 1;

    printf("\n" C_BOLD C_CYAN "Ping statistics for %s:" C_RESET "\n", g_target_ip);
    int lost = g_sent - g_received;
    int loss_pct = g_sent > 0 ? (lost * 100) / g_sent : 0;
    const char* loss_color = loss_pct == 0   ? C_GREEN
                           : loss_pct < 25   ? C_YELLOW
                                             : C_RED;
    printf("    Packets: Sent = " C_BOLD "%d" C_RESET
           ", Received = " C_GREEN "%d" C_RESET
           ", Lost = " C_RED "%d" C_RESET
           " (%s%d%% loss" C_RESET ")\n",
           g_sent, g_received, lost, loss_color, loss_pct);

    if (g_received > 0) {
        unsigned avg = (unsigned)(g_rtt_total / g_received);
        printf(C_BOLD C_CYAN "Approximate round trip times in milli-seconds:" C_RESET "\n");
        printf("    Minimum = " C_GREEN "%ums" C_RESET
               ", Maximum = " C_YELLOW "%ums" C_RESET
               ", Average = " C_BLUE "%ums" C_RESET "\n",
               g_rtt_min, g_rtt_max, avg);
    }
}

typedef struct {
    struct in_addr from;
    unsigned       bytes;
    unsigned       ms;
    unsigned       ttl;
} ping_reply;

#ifdef _WIN32
static HANDLE g_icmp;

static BOOL WINAPI ctrl_handler(DWORD sig) {
    (void)sig;
    g_running = 0;
    return TRUE;
}

static const char* ip_status_str(ULONG st) {
    switch (st) {
        case IP_SUCCESS:                 return "success";
        case IP_BUF_TOO_SMALL:           return "buffer too small";
        case IP_DEST_NET_UNREACHABLE:    return "destination network unreachable";
        case IP_DEST_HOST_UNREACHABLE:   return "destination host unreachable";
        case IP_DEST_PROT_UNREACHABLE:   return "destination protocol unreachable";
        case IP_DEST_PORT_UNREACHABLE:   return "destination port unreachable";
        case IP_NO_RESOURCES:            return "no resources";
        case IP_BAD_OPTION:              return "bad option";
        case IP_HW_ERROR:                return "hardware error";
        case IP_PACKET_TOO_BIG:          return "packet too big";
        case IP_REQ_TIMED_OUT:           return "request timed out";
        case IP_BAD_REQ:                 return "bad request";
        case IP_BAD_ROUTE:               return "bad route";
        case IP_TTL_EXPIRED_TRANSIT:     return "ttl expired in transit";
        case IP_TTL_EXPIRED_REASSEM:     return "ttl expired in reassembly";
        case IP_PARAM_PROBLEM:           return "parameter problem";
        case IP_SOURCE_QUENCH:           return "source quench";
        case IP_OPTION_TOO_BIG:          return "option too big";
        case IP_BAD_DESTINATION:         return "bad destination";
        case IP_GENERAL_FAILURE:         return "general failure";
        default:                         return "unknown error";
    }
}

static int icmp_open(void) {
    g_icmp = IcmpCreateFile();
    if (g_icmp != INVALID_HANDLE_VALUE) return 1;
    fprintf(stderr, C_RED "[!] IcmpCreateFile failed: %lu" C_RESET "\n", GetLastError());
    return 0;
}

static void icmp_close(void) {
    IcmpCloseHandle(g_icmp);
}

static int icmp_ping(struct in_addr to, char* data, int size, int ttl, int timeout, ping_reply* r) {
    DWORD reply_sz = sizeof(ICMP_ECHO_REPLY) + size + 8 + 128;
    PICMP_ECHO_REPLY er = (PICMP_ECHO_REPLY)malloc(reply_sz);
    IP_OPTION_INFORMATION opts;
    int ok;

    if (!er) return 0;
    memset(&opts, 0, sizeof(opts));
    opts.Ttl = (UCHAR)ttl;

    ok = IcmpSendEcho(g_icmp, to.s_addr, data, (WORD)size, &opts, er, reply_sz, (DWORD)timeout)
         && er->Status == IP_SUCCESS;
    if (ok) {
        r->from.s_addr = er->Address;
        r->bytes = er->DataSize;
        r->ms    = er->RoundTripTime;
        r->ttl   = er->Options.Ttl;
    }
    free(er);
    return ok;
}
#else
static int g_sock;
static int g_raw;

static void ctrl_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static unsigned short checksum(const void* data, int len) {
    const unsigned short* p = data;
    unsigned sum = 0;

    for (; len > 1; len -= 2) sum += *p++;
    if (len) sum += *(const unsigned char*)p;
    sum = (sum >> 16) + (sum & 0xFFFF);
    return (unsigned short)~(sum + (sum >> 16));
}

static int icmp_open(void) {
    int on = 1;

    /* works without root when net.ipv4.ping_group_range allows it */
    g_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (g_sock < 0) {
        g_raw  = 1;
        g_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    }
    if (g_sock < 0) {
        fprintf(stderr, C_RED "[!] could not open icmp socket: %s (try sudo)" C_RESET "\n", strerror(errno));
        return 0;
    }
    setsockopt(g_sock, IPPROTO_IP, IP_RECVTTL, &on, sizeof(on));
    return 1;
}

static void icmp_close(void) {
    close(g_sock);
}

static int icmp_ping(struct in_addr to, char* data, int size, int ttl, int timeout, ping_reply* r) {
    static struct { struct icmphdr hdr; char data[65500]; } pkt;
    static unsigned char buf[65536];
    unsigned short id = (unsigned short)(long long)(now_ms() * 1000);
    struct sockaddr_in addr, from;
    double start;
    int left;

    /* a new socket gets a new id, so late replies to the last ping don't count */
    icmp_close();
    if (!icmp_open()) return 0;
    struct pollfd pfd = { g_sock, POLLIN, 0 };

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr   = to;

    memset(&pkt.hdr, 0, sizeof(pkt.hdr));
    pkt.hdr.type = ICMP_ECHO;
    pkt.hdr.un.echo.id = htons(id);
    pkt.hdr.un.echo.sequence = htons(id);
    memcpy(pkt.data, data, size);
    pkt.hdr.checksum = checksum(&pkt, sizeof(pkt.hdr) + size);

    setsockopt(g_sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
    start = now_ms();
    if (sendto(g_sock, &pkt, sizeof(pkt.hdr) + size, 0, (struct sockaddr*)&addr, sizeof(addr)) < 0)
        return 0;

    while ((left = timeout - (int)(now_ms() - start)) > 0) {
        union { struct cmsghdr hdr; char buf[CMSG_SPACE(sizeof(int))]; } ctl;
        struct iovec iov = { buf, sizeof(buf) };
        struct msghdr msg = {0};
        struct cmsghdr* c;
        struct icmphdr h;
        int n, off;

        if (poll(&pfd, 1, left) <= 0) continue;

        msg.msg_name       = &from;
        msg.msg_namelen    = sizeof(from);
        msg.msg_iov        = &iov;
        msg.msg_iovlen     = 1;
        msg.msg_control    = &ctl;
        msg.msg_controllen = sizeof(ctl);
        n = (int)recvmsg(g_sock, &msg, MSG_DONTWAIT);

        /* raw sockets get the ip header and everyone else's icmp too */
        off = g_raw ? (buf[0] & 15) * 4 : 0;
        if (n < off + (int)sizeof(h)) continue;
        memcpy(&h, buf + off, sizeof(h));
        if (h.type != ICMP_ECHOREPLY) continue;
        if (g_raw && (h.un.echo.id != htons(id) || from.sin_addr.s_addr != to.s_addr)) continue;
        if (h.un.echo.sequence != htons(id)) {
            /* VirtualBox's NAT answers every waiting ping with the first reply it gets, so ask again */
            sendto(g_sock, &pkt, sizeof(pkt.hdr) + size, 0, (struct sockaddr*)&addr, sizeof(addr));
            continue;
        }

        r->ms    = (unsigned)(now_ms() - start);
        r->from  = from.sin_addr;
        r->bytes = n - off - sizeof(h);
        r->ttl   = 0;
        for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c))
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL)
                memcpy(&r->ttl, CMSG_DATA(c), sizeof(r->ttl));
        return 1;
    }
    return 0;
}
#endif

static int resolve_host(const char* host, struct in_addr* out, char* ip_str, size_t ip_str_sz) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_RAW;

    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return 0;

    struct sockaddr_in* sa = (struct sockaddr_in*)res->ai_addr;
    *out = sa->sin_addr;
    inet_ntop(AF_INET, &sa->sin_addr, ip_str, (socklen_t)ip_str_sz);
    freeaddrinfo(res);
    return 1;
}

static void normalize_host(const char* in, char* out, size_t outsz) {
    const char* p = in;
    const char* sep;
    char* at;
    char* colon;
    size_t n = 0;

    while (*p == ' ' || *p == '\t') p++;
    sep = strstr(p, "://");
    if (sep) p = sep + 3;

    if (*p == '[') {
        p++;
        while (*p && *p != ']' && n + 1 < outsz) out[n++] = *p++;
    } else {
        while (*p && *p != '/' && *p != '?' && *p != '#' && n + 1 < outsz) out[n++] = *p++;
    }
    out[n] = 0;

    at = strrchr(out, '@');
    if (at) memmove(out, at + 1, strlen(at + 1) + 1);

    colon = strchr(out, ':');
    if (colon && !strchr(colon + 1, ':')) *colon = 0;

    n = strlen(out);
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\t')) out[--n] = 0;
    while (n > 1 && out[n - 1] == '.') out[--n] = 0;
}

static int parse_num(const char* s, long lo, long hi, int* out) {
    char* end;
    long v;

    if (!*s) return 0;
    v = strtol(s, &end, 10);
    if (*end || v < lo || v > hi) return 0;
    *out = (int)v;
    return 1;
}

static void print_usage(const char* prog) {
    printf(C_BOLD "Usage:" C_RESET " %s [options] <host>\n\n", prog);
    printf(C_BOLD "Options:" C_RESET "\n");
    printf("  " C_CYAN "-t" C_RESET "          ping the host until stopped (Ctrl+C)\n");
    printf("  " C_CYAN "-n <count>" C_RESET "  number of echo requests to send (default 4)\n");
    printf("  " C_CYAN "-l <size>" C_RESET "   send buffer size in bytes (default 32, max 65500)\n");
    printf("  " C_CYAN "-w <ms>" C_RESET "     timeout in milliseconds per reply (default 1000)\n");
    printf("  " C_CYAN "-i <ttl>" C_RESET "    time to live (default 128)\n");
    printf("  " C_CYAN "-h" C_RESET "          show this help\n\n");
    printf(C_DIM "Example: %s -n 10 google.com\n" C_RESET, prog);
}

#ifdef _WIN32
static void set_console_icon(void)
{
    HWND con = GetConsoleWindow();
    HICON icon = LoadIcon(GetModuleHandle(NULL), MAKEINTRESOURCE(1));

    if (con && icon) {
        SendMessage(con, WM_SETICON, ICON_BIG, (LPARAM)icon);
        SendMessage(con, WM_SETICON, ICON_SMALL, (LPARAM)icon);
    }
}
#endif

int main(int argc, char* argv[]) {
#ifdef _WIN32
    set_console_icon();
#endif
#ifdef _WIN32
    SetConsoleTitleA("Rhino is a God");
    SetConsoleOutputCP(CP_UTF8);
    enable_vt_mode();
#else
    if (isatty(STDOUT_FILENO)) printf("\x1b]0;Rhino is a God\x07");
#endif

    print_title_border("Rhino's ICMP Ping Tool");
    printf(C_GRAY "  icmp v1.1 - Copyright (c) 2026 @rhino241" C_RESET "\n\n");

    int  opt_count    = 4;
    int  opt_forever  = 0;
    int  opt_size     = 32;
    int  opt_timeout  = 1000;
    int  opt_ttl      = 128;
    const char* host  = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0)          opt_forever = 1;
        else if (strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "-l") == 0 ||
                 strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "-i") == 0) {
            const char* opt = argv[i];
            if (i + 1 >= argc) {
                fprintf(stderr, C_RED "[!] missing value for %s" C_RESET "\n", opt);
                return 1;
            }
            i++;
            if (opt[1] == 'n' && !parse_num(argv[i], 1, 1000000, &opt_count)) {
                fprintf(stderr, C_RED "[!] -n must be 1..1000000" C_RESET "\n");
                return 1;
            }
            if (opt[1] == 'l' && !parse_num(argv[i], 0, 65500, &opt_size)) {
                fprintf(stderr, C_RED "[!] -l must be 0..65500" C_RESET "\n");
                return 1;
            }
            if (opt[1] == 'w' && !parse_num(argv[i], 1, 60000, &opt_timeout)) {
                fprintf(stderr, C_RED "[!] -w must be 1..60000" C_RESET "\n");
                return 1;
            }
            if (opt[1] == 'i' && !parse_num(argv[i], 1, 255, &opt_ttl)) {
                fprintf(stderr, C_RED "[!] -i must be 1..255" C_RESET "\n");
                return 1;
            }
        }
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        else if (argv[i][0] != '-') host = argv[i];
        else {
            fprintf(stderr, C_RED "[!] unknown option: %s" C_RESET "\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!host) {
        print_usage(argv[0]);
        return 1;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, C_RED "[!] WSAStartup failed" C_RESET "\n");
        return 1;
    }
#endif

    struct in_addr target;
    char host_buf[256];
    normalize_host(host, host_buf, sizeof(host_buf));
    if (!*host_buf) {
        fprintf(stderr, C_RED "[!] no host found in '%s'" C_RESET "\n", host);
        WSACleanup();
        return 1;
    }
    host = host_buf;
    strncpy(g_target_host, host, sizeof(g_target_host) - 1);
    if (!resolve_host(host, &target, g_target_ip, sizeof(g_target_ip))) {
        fprintf(stderr, C_RED "[!] could not resolve '%s'" C_RESET "\n", host);
        WSACleanup();
        return 1;
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
#else
    signal(SIGINT, ctrl_handler);
#endif

    if (strcmp(host, g_target_ip) == 0) {
        printf(C_BOLD "Pinging %s" C_RESET, g_target_ip);
    } else {
        printf(C_BOLD "Pinging %s" C_RESET C_DIM " [%s]" C_RESET,
               host, g_target_ip);
    }
    printf(" with " C_BOLD "%d" C_RESET " bytes of data:\n\n", opt_size);

    if (!icmp_open()) {
        WSACleanup();
        return 1;
    }

    char* send_buf = (char*)malloc(opt_size ? opt_size : 1);
    if (!send_buf) {
        fprintf(stderr, C_RED "[!] out of memory" C_RESET "\n");
        icmp_close();
        WSACleanup();
        return 1;
    }
    for (int i = 0; i < opt_size; i++) send_buf[i] = (char)('a' + (i % 23));

    for (int i = 0; (opt_forever || i < opt_count) && g_running; i++) {
        ping_reply r;
        int ok = icmp_ping(target, send_buf, opt_size, opt_ttl, opt_timeout, &r);

        g_sent++;

        if (!ok) {
            printf(C_RED C_BOLD "That Bitch Got Hit!!" C_RESET "\n");
        } else {
            char from_str[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &r.from, from_str, sizeof(from_str));

            const char* rc = r.ms < 50  ? C_GREEN
                          : r.ms < 150 ? C_YELLOW
                                       : C_RED;
            if (r.ms == 0) {
                printf("  Reply from " C_BOLD "%s" C_RESET
                       ": bytes=" C_BOLD "%u" C_RESET
                       " time=" C_GREEN "<1ms" C_RESET
                       " TTL=" C_BLUE "%u" C_RESET "\n",
                       from_str, r.bytes, r.ttl);
            } else {
                printf("  Reply from " C_BOLD "%s" C_RESET
                       ": bytes=" C_BOLD "%u" C_RESET
                       " time=%s%ums" C_RESET
                       " TTL=" C_BLUE "%u" C_RESET "\n",
                       from_str, r.bytes, rc, r.ms, r.ttl);
            }

            g_received++;
            g_rtt_total += r.ms;
            if (r.ms < g_rtt_min) g_rtt_min = r.ms;
            if (r.ms > g_rtt_max) g_rtt_max = r.ms;
        }

        fflush(stdout);

        if ((opt_forever || i + 1 < opt_count) && g_running) {
            for (int s = 0; s < 10 && g_running; s++) Sleep(100);
        }
    }

    print_stats();

    free(send_buf);
    icmp_close();
    WSACleanup();
    return g_received > 0 ? 0 : 1;
}
