#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_phy_init.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"

#include "aquila_stream.h"
#include "hardware.h"
#include "mac.h"
#include "ota_server.h"
#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST
#include "coex_ble_test.h"
#endif

#if !(defined(CONFIG_IDF_TARGET_ESP32) || defined(CONFIG_IDF_TARGET_ESP32S3))
#error "Unsupported target: only esp32 and esp32s3 are supported"
#endif

static const char *TAG = "main";
static volatile bool s_hw_task_started = false;

void openmac_ensure_hw_started(void) {
    if (s_hw_task_started) {
        return;
    }
    s_hw_task_started = true;
    openmac_init_mac_addresses();
    BaseType_t task_ok = xTaskCreatePinnedToCore(&wifi_hardware_task, "wifi_hardware", 6144, NULL, 23, NULL, 0);
    assert(task_ok == pdPASS);
}

#if CONFIG_OPENMAC_BENCH_CLI
#define OPENMAC_IPERF_PORT  5001
#define OPENMAC_IPERF_BUFSZ 1460

typedef struct {
    bool is_server;
    bool is_udp;
    uint32_t duration_s;
    struct in_addr dst_ip;
} openmac_iperf_cfg_t;

static TaskHandle_t s_iperf_task = NULL;
static volatile bool s_iperf_abort = false;

static void iperf_report_interval(uint32_t sec_idx, uint64_t bytes, int64_t dt_us) {
    double secs = (dt_us > 0) ? ((double)dt_us / 1000000.0) : 1.0;
    double mbps = ((double)bytes * 8.0) / (secs * 1000000.0);
    printf("[%2" PRIu32 "-%2" PRIu32 " s] %" PRIu64 " bytes  %.2f Mbps\n",
           sec_idx, sec_idx + 1U, bytes, mbps);
}

static void iperf_report_summary(uint64_t total_bytes, int64_t total_us) {
    double total_s = (total_us > 0) ? ((double)total_us / 1000000.0) : 0.001;
    double mbps = ((double)total_bytes * 8.0) / (total_s * 1000000.0);
    printf("[SUM] %" PRIu64 " bytes in %.2f s  %.2f Mbps\n", total_bytes, total_s, mbps);
}

static void openmac_iperf_task(void *arg) {
    openmac_iperf_cfg_t cfg = *(const openmac_iperf_cfg_t *)arg;
    free(arg);

    uint8_t *buf = (uint8_t *)malloc(OPENMAC_IPERF_BUFSZ);
    if (!buf) {
        printf("iperf: out of memory\n");
        s_iperf_task = NULL;
        vTaskDelete(NULL);
        return;
    }
    for (size_t i = 0; i < OPENMAC_IPERF_BUFSZ; i++) {
        buf[i] = (uint8_t)('0' + (i % 10U));
    }

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 1;

    uint64_t total_bytes = 0;
    uint64_t interval_bytes = 0;
    int64_t start_us = esp_timer_get_time();
    int64_t last_report_us = start_us;
    uint32_t sec_idx = 0;
    bool have_traffic = false;

    if (cfg.is_server && !cfg.is_udp) {
        int listen_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_fd < 0) {
            printf("iperf: socket failed (%d)\n", errno);
            goto out;
        }
        int opt = 1;
        (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        (void)setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(OPENMAC_IPERF_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);

        if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            listen(listen_fd, 1) != 0) {
            printf("iperf: tcp bind/listen failed (%d)\n", errno);
            close(listen_fd);
            goto out;
        }

        printf("iperf: TCP server listening on port %d\n", OPENMAC_IPERF_PORT);
        int client_fd = -1;
        int64_t wait_start_us = esp_timer_get_time();
        while (!s_iperf_abort) {
            struct sockaddr_in peer;
            socklen_t peer_len = sizeof(peer);
            client_fd = accept(listen_fd, (struct sockaddr *)&peer, &peer_len);
            if (client_fd >= 0) {
                printf("iperf: TCP client %s:%u connected\n",
                       inet_ntoa(peer.sin_addr), (unsigned)ntohs(peer.sin_port));
                break;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                printf("iperf: accept failed (%d)\n", errno);
                break;
            }
            if (cfg.duration_s > 0 &&
                (esp_timer_get_time() - wait_start_us) >= (int64_t)cfg.duration_s * 1000000LL) {
                printf("iperf: server timed out waiting for client\n");
                break;
            }
        }
        close(listen_fd);

        if (client_fd >= 0) {
            (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            start_us = esp_timer_get_time();
            last_report_us = start_us;
            have_traffic = true;
            while (!s_iperf_abort) {
                ssize_t n = recv(client_fd, buf, OPENMAC_IPERF_BUFSZ, 0);
                int64_t now_us = esp_timer_get_time();
                if (n > 0) {
                    total_bytes += (uint64_t)n;
                    interval_bytes += (uint64_t)n;
                } else if (n == 0) {
                    break;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    printf("iperf: recv error (%d)\n", errno);
                    break;
                }
                if (now_us - last_report_us >= 1000000LL) {
                    iperf_report_interval(sec_idx++, interval_bytes, now_us - last_report_us);
                    interval_bytes = 0;
                    last_report_us = now_us;
                }
                if (cfg.duration_s > 0 &&
                    (now_us - start_us) >= (int64_t)cfg.duration_s * 1000000LL) {
                    break;
                }
            }
            close(client_fd);
        }
    } else if (cfg.is_server && cfg.is_udp) {
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd < 0) {
            printf("iperf: socket failed (%d)\n", errno);
            goto out;
        }
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(OPENMAC_IPERF_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);

        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            printf("iperf: udp bind failed (%d)\n", errno);
            close(fd);
            goto out;
        }

        printf("iperf: UDP server listening on port %d\n", OPENMAC_IPERF_PORT);
        int64_t wait_start_us = esp_timer_get_time();
        int64_t last_rx_us = wait_start_us;
        while (!s_iperf_abort) {
            ssize_t n = recvfrom(fd, buf, OPENMAC_IPERF_BUFSZ, 0, NULL, NULL);
            int64_t now_us = esp_timer_get_time();
            if (n > 0) {
                if (!have_traffic) {
                    have_traffic = true;
                    start_us = now_us;
                    last_report_us = now_us;
                }
                total_bytes += (uint64_t)n;
                interval_bytes += (uint64_t)n;
                last_rx_us = now_us;
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                printf("iperf: recvfrom error (%d)\n", errno);
                break;
            }
            if (have_traffic) {
                if (now_us - last_report_us >= 1000000LL) {
                    iperf_report_interval(sec_idx++, interval_bytes, now_us - last_report_us);
                    interval_bytes = 0;
                    last_report_us = now_us;
                }
                if ((now_us - last_rx_us) >= 3000000LL) {
                    break;
                }
                if (cfg.duration_s > 0 &&
                    (now_us - start_us) >= (int64_t)cfg.duration_s * 1000000LL) {
                    break;
                }
            } else if (cfg.duration_s > 0 &&
                       (now_us - wait_start_us) >= (int64_t)cfg.duration_s * 1000000LL) {
                printf("iperf: UDP server timed out waiting for packets\n");
                break;
            }
        }
        close(fd);
    } else if (!cfg.is_server && !cfg.is_udp) {
        int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) {
            printf("iperf: socket failed (%d)\n", errno);
            goto out;
        }
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(OPENMAC_IPERF_PORT);
        dst.sin_addr = cfg.dst_ip;

        printf("iperf: TCP client -> %s:%d for %" PRIu32 " s\n",
               inet_ntoa(dst.sin_addr), OPENMAC_IPERF_PORT, cfg.duration_s);
        if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
            printf("iperf: connect failed (%d)\n", errno);
            close(fd);
            goto out;
        }

        start_us = esp_timer_get_time();
        last_report_us = start_us;
        have_traffic = true;
        int64_t limit_us = (int64_t)cfg.duration_s * 1000000LL;
        while (!s_iperf_abort) {
            int64_t now_us = esp_timer_get_time();
            if (now_us - start_us >= limit_us) {
                break;
            }
            ssize_t n = send(fd, buf, OPENMAC_IPERF_BUFSZ, 0);
            now_us = esp_timer_get_time();
            if (n > 0) {
                total_bytes += (uint64_t)n;
                interval_bytes += (uint64_t)n;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOMEM) {
                vTaskDelay(pdMS_TO_TICKS(5));
            } else {
                printf("iperf: send error (%d)\n", errno);
                break;
            }
            if (now_us - last_report_us >= 1000000LL) {
                iperf_report_interval(sec_idx++, interval_bytes, now_us - last_report_us);
                interval_bytes = 0;
                last_report_us = now_us;
            }
        }
        close(fd);
    } else {
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd < 0) {
            printf("iperf: socket failed (%d)\n", errno);
            goto out;
        }

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(OPENMAC_IPERF_PORT);
        dst.sin_addr = cfg.dst_ip;

        printf("iperf: UDP client -> %s:%d for %" PRIu32 " s\n",
               inet_ntoa(dst.sin_addr), OPENMAC_IPERF_PORT, cfg.duration_s);

        start_us = esp_timer_get_time();
        last_report_us = start_us;
        have_traffic = true;
        uint32_t seq = 0;
        int64_t limit_us = (int64_t)cfg.duration_s * 1000000LL;
        while (!s_iperf_abort) {
            int64_t now_us = esp_timer_get_time();
            if (now_us - start_us >= limit_us) {
                break;
            }
            uint32_t net_seq = htonl(seq++);
            uint32_t net_sec = htonl((uint32_t)((now_us - start_us) / 1000000LL));
            uint32_t net_usec = htonl((uint32_t)((now_us - start_us) % 1000000LL));
            memcpy(buf, &net_seq, sizeof(net_seq));
            memcpy(buf + 4, &net_sec, sizeof(net_sec));
            memcpy(buf + 8, &net_usec, sizeof(net_usec));

            ssize_t n = sendto(fd, buf, OPENMAC_IPERF_BUFSZ, 0,
                               (struct sockaddr *)&dst, sizeof(dst));
            now_us = esp_timer_get_time();
            if (n > 0) {
                total_bytes += (uint64_t)n;
                interval_bytes += (uint64_t)n;
            } else if (errno == ENOMEM || errno == ENOBUFS ||
                       errno == EAGAIN || errno == EWOULDBLOCK) {
                vTaskDelay(pdMS_TO_TICKS(2));
            } else {
                printf("iperf: sendto error (%d)\n", errno);
                break;
            }
            if (now_us - last_report_us >= 1000000LL) {
                iperf_report_interval(sec_idx++, interval_bytes, now_us - last_report_us);
                interval_bytes = 0;
                last_report_us = now_us;
            }
        }
        close(fd);
    }

    if (have_traffic) {
        int64_t end_us = esp_timer_get_time();
        if (interval_bytes > 0) {
            iperf_report_interval(sec_idx, interval_bytes, end_us - last_report_us);
        }
        iperf_report_summary(total_bytes, end_us - start_us);
    }

out:
    free(buf);
    s_iperf_task = NULL;
    vTaskDelete(NULL);
}

static int split_args(char *line, char *argv[], int max_args) {
    int argc = 0;
    char *p = line;
    while (*p != '\0' && argc < max_args) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        argv[argc++] = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
    }
    return argc;
}

static void cli_print_help(void) {
    printf(
        "OpenMAC CLI commands:\n"
        "  help\n"
        "  status\n"
        "  mac\n"
        "  mode <mesh [ch]|sta|ap|apsta>\n"
        "  start | stop\n"
        "  sta <ssid> [pass|-] [open|wpa2|wpa3|auto]\n"
        "  connect | disconnect\n"
        "  ap <ssid> [pass]\n"
        "  deauth [aid]\n"
        "  scan [ch]\n"
        "  chan <1..13> [20|40+|40-]\n"
        "  csa <1..13> [20|40+|40-]\n"
        "  mesh <id> [pass|-] [root|nonroot]\n"
        "  dhcp <on|off>\n"
        "  ip <addr> <mask> <gw>\n"
        "  ping <ip> [count]\n"
        "  iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n"
        "  csi on [ip] [port] | off | status | dump [n]\n"
        "  csi gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off\n"
        "  csi rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms> | probe [ht20|ht40] [n]\n"
        "  ota status | confirm\n"
        "  reboot\n");
}

static void cli_handle_line(char *line) {
    char *argv[8];
    int argc = split_args(line, argv, 8);
    if (argc == 0) {
        return;
    }

    if (strcmp(argv[0], "help") == 0) {
        cli_print_help();
    } else if (strcmp(argv[0], "status") == 0) {
        uint8_t ch = 0;
        wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
        esp_wifi_get_channel(&ch, &sec);
        wifi_mode_t mode = WIFI_MODE_NULL;
        esp_wifi_get_mode(&mode);
        printf("mode=%d ch=%u sec=%d\n", (int)mode, (unsigned)ch, (int)sec);
        wifi_ap_record_t ap_info;
        if (esp_wifi_sta_get_ap_info(&ap_info) == ESP_OK) {
            printf("sta connected: ssid=%s bssid=%02x:%02x:%02x:%02x:%02x:%02x rssi=%d auth=%d ht40=%d\n",
                   (const char *)ap_info.ssid,
                   ap_info.bssid[0], ap_info.bssid[1], ap_info.bssid[2],
                   ap_info.bssid[3], ap_info.bssid[4], ap_info.bssid[5],
                   (int)ap_info.rssi, (int)ap_info.authmode,
                   ap_info.bandwidth == WIFI_BW_HT40 ? 1 : 0);
        }
        wifi_sta_list_t sta_list;
        if (esp_wifi_ap_get_sta_list(&sta_list) == ESP_OK && sta_list.num > 0) {
            printf("ap clients (%d):\n", sta_list.num);
            for (int i = 0; i < sta_list.num; i++) {
                printf("  [%d] %02x:%02x:%02x:%02x:%02x:%02x rssi=%d\n",
                       i,
                       sta_list.sta[i].mac[0], sta_list.sta[i].mac[1], sta_list.sta[i].mac[2],
                       sta_list.sta[i].mac[3], sta_list.sta[i].mac[4], sta_list.sta[i].mac[5],
                       (int)sta_list.sta[i].rssi);
            }
        }
        openmac_netif_print_status();
    } else if (strcmp(argv[0], "mac") == 0) {
        uint8_t m1[6] = {0}, m2[6] = {0};
        esp_wifi_get_mac(WIFI_IF_STA, m1);
        esp_wifi_get_mac(WIFI_IF_AP, m2);
        printf("sta/mesh=%02x:%02x:%02x:%02x:%02x:%02x ap=%02x:%02x:%02x:%02x:%02x:%02x\n",
               m1[0], m1[1], m1[2], m1[3], m1[4], m1[5],
               m2[0], m2[1], m2[2], m2[3], m2[4], m2[5]);
    } else if (strcmp(argv[0], "mode") == 0 && argc >= 2) {
        if (strcmp(argv[1], "mesh") == 0) {
            uint8_t mesh_ch = (uint8_t)CONFIG_OPENMAC_MESH_CHANNEL;
            if (argc >= 3) {
                int parsed_ch = atoi(argv[2]);
                if (parsed_ch < 1 || parsed_ch > 13) {
                    printf("invalid mesh channel: %s\n", argv[2]);
                    return;
                }
                mesh_ch = (uint8_t)parsed_ch;
            }
            wifi_second_chan_t mesh_sec = WIFI_SECOND_CHAN_NONE;
#if CONFIG_OPENMAC_HT40_ENABLE
            mesh_sec = (mesh_ch <= 9U) ? WIFI_SECOND_CHAN_ABOVE : WIFI_SECOND_CHAN_BELOW;
#endif
            esp_wifi_stop();
            openmac_netif_set_mesh_active(true);
            esp_wifi_set_channel(mesh_ch, mesh_sec);
            openmac_wifi_set_mesh_mode(NULL, NULL, false);
            esp_wifi_start();
        } else if (strcmp(argv[1], "sta") == 0 ||
                   strcmp(argv[1], "ap") == 0 ||
                   strcmp(argv[1], "apsta") == 0) {
            wifi_mode_t target = WIFI_MODE_STA;
            if (strcmp(argv[1], "ap") == 0) {
                target = WIFI_MODE_AP;
            } else if (strcmp(argv[1], "apsta") == 0) {
                target = WIFI_MODE_APSTA;
            }
            esp_wifi_stop();
            openmac_netif_set_mesh_active(false);
            esp_wifi_set_mode(target);
            esp_wifi_start();
        } else {
            printf("unknown mode: %s\n", argv[1]);
        }
    } else if (strcmp(argv[0], "start") == 0) {
        esp_wifi_start();
    } else if (strcmp(argv[0], "stop") == 0) {
        esp_wifi_stop();
    } else if (strcmp(argv[0], "sta") == 0 && argc >= 2) {
        wifi_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        strncpy((char *)cfg.sta.ssid, argv[1], sizeof(cfg.sta.ssid) - 1);
        if (argc >= 3 && strcmp(argv[2], "-") != 0) {
            strncpy((char *)cfg.sta.password, argv[2], sizeof(cfg.sta.password) - 1);
        }
        cfg.sta.pmf_cfg.capable = true;
        if (argc >= 4) {
            if (strcmp(argv[3], "open") == 0) {
                cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
            } else if (strcmp(argv[3], "wpa2") == 0) {
                cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
            } else if (strcmp(argv[3], "wpa3") == 0) {
                cfg.sta.threshold.authmode = WIFI_AUTH_WPA3_PSK;
            } else {
                cfg.sta.threshold.authmode = WIFI_AUTH_WPA_WPA2_PSK;
            }
        }
        esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &cfg);
        printf("esp_wifi_set_config(STA): %s\n", esp_err_to_name(err));
    } else if (strcmp(argv[0], "connect") == 0) {
        printf("esp_wifi_connect: %s\n", esp_err_to_name(esp_wifi_connect()));
    } else if (strcmp(argv[0], "disconnect") == 0) {
        printf("esp_wifi_disconnect: %s\n", esp_err_to_name(esp_wifi_disconnect()));
    } else if (strcmp(argv[0], "ap") == 0 && argc >= 2) {
        wifi_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        strncpy((char *)cfg.ap.ssid, argv[1], sizeof(cfg.ap.ssid) - 1);
        cfg.ap.ssid_len = (uint8_t)strlen((const char *)cfg.ap.ssid);
        cfg.ap.max_connection = 8;
        cfg.ap.beacon_interval = 100;
        if (argc >= 3 && strlen(argv[2]) >= 8) {
            strncpy((char *)cfg.ap.password, argv[2], sizeof(cfg.ap.password) - 1);
            cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
        } else {
            cfg.ap.authmode = WIFI_AUTH_OPEN;
        }
        esp_err_t err = esp_wifi_set_config(WIFI_IF_AP, &cfg);
        printf("esp_wifi_set_config(AP): %s\n", esp_err_to_name(err));
    } else if (strcmp(argv[0], "deauth") == 0) {
        uint16_t aid = (argc >= 2) ? (uint16_t)atoi(argv[1]) : 0;
        printf("esp_wifi_deauth_sta(%u): %s\n", (unsigned)aid, esp_err_to_name(esp_wifi_deauth_sta(aid)));
    } else if (strcmp(argv[0], "scan") == 0) {
        wifi_scan_config_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;
        if (argc >= 2) {
            sc.channel = (uint8_t)atoi(argv[1]);
        }
        esp_err_t err = esp_wifi_scan_start(&sc, true);
        if (err == ESP_OK) {
            uint16_t n = 16;
            wifi_ap_record_t recs[16];
            if (esp_wifi_scan_get_ap_records(&n, recs) == ESP_OK) {
                printf("scan results (%u):\n", (unsigned)n);
                for (uint16_t i = 0; i < n; i++) {
                    printf("  [%u] ch=%2u rssi=%4d auth=%d ht40=%d ssid=%s (%02x:%02x:%02x:%02x:%02x:%02x)\n",
                           (unsigned)i, (unsigned)recs[i].primary, (int)recs[i].rssi,
                           (int)recs[i].authmode, recs[i].bandwidth == WIFI_BW_HT40 ? 1 : 0,
                           (const char *)recs[i].ssid,
                           recs[i].bssid[0], recs[i].bssid[1], recs[i].bssid[2],
                           recs[i].bssid[3], recs[i].bssid[4], recs[i].bssid[5]);
                }
            }
        } else {
            printf("scan failed: %s\n", esp_err_to_name(err));
        }
    } else if ((strcmp(argv[0], "chan") == 0 || strcmp(argv[0], "csa") == 0) && argc >= 2) {
        uint8_t ch = (uint8_t)atoi(argv[1]);
        wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
        if (argc >= 3) {
            if (strcmp(argv[2], "40+") == 0) {
                sec = WIFI_SECOND_CHAN_ABOVE;
            } else if (strcmp(argv[2], "40-") == 0) {
                sec = WIFI_SECOND_CHAN_BELOW;
            }
        }
        printf("%s(%u, %d): %s\n",
               argv[0], (unsigned)ch, (int)sec, esp_err_to_name(esp_wifi_set_channel(ch, sec)));
    } else if (strcmp(argv[0], "mesh") == 0 && argc >= 2) {
        const char *pass = (argc >= 3 && strcmp(argv[2], "-") != 0) ? argv[2] : "";
        bool is_root = (argc >= 4 && strcmp(argv[3], "root") == 0);
        openmac_wifi_set_mesh_mode(argv[1], pass, is_root);
        printf("updated mesh config id=%s root=%d\n", argv[1], is_root ? 1 : 0);
    } else if (strcmp(argv[0], "dhcp") == 0 && argc >= 2) {
        bool enable = false;
        if (strcmp(argv[1], "on") == 0) {
            enable = true;
        } else if (strcmp(argv[1], "off") != 0) {
            printf("usage: dhcp <on|off>\n");
            return;
        }
        printf("mesh dhcp %s: %s\n", argv[1], esp_err_to_name(openmac_mesh_set_dhcp(enable)));
    } else if (strcmp(argv[0], "ip") == 0 && argc >= 4) {
        printf("mesh ip %s/%s gw %s: %s\n", argv[1], argv[2], argv[3],
               esp_err_to_name(openmac_mesh_set_static_ip(argv[1], argv[2], argv[3])));
    } else if (strcmp(argv[0], "ping") == 0 && argc >= 2) {
        uint32_t cnt = (argc >= 3) ? (uint32_t)atoi(argv[2]) : 5U;
        printf("ping %s: %s\n", argv[1], esp_err_to_name(openmac_ping_host(argv[1], cnt, 500)));
    } else if (strcmp(argv[0], "iperf") == 0 && argc >= 2) {
        if (strcmp(argv[1], "stop") == 0) {
            if (s_iperf_task != NULL) {
                s_iperf_abort = true;
                printf("iperf stopping\n");
            } else {
                printf("iperf not running\n");
            }
            return;
        }
        if (s_iperf_task != NULL) {
            printf("iperf already running (use 'iperf stop')\n");
            return;
        }
        openmac_iperf_cfg_t *cfg = (openmac_iperf_cfg_t *)calloc(1, sizeof(*cfg));
        if (!cfg) {
            printf("iperf: out of memory\n");
            return;
        }
        bool have_mode = false;
        bool have_dur = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "-s") == 0) {
                cfg->is_server = true;
                have_mode = true;
            } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
                cfg->is_server = false;
                if (inet_aton(argv[++i], &cfg->dst_ip) == 0) {
                    printf("iperf: invalid ip '%s'\n", argv[i]);
                    free(cfg);
                    return;
                }
                have_mode = true;
            } else if (strcmp(argv[i], "-u") == 0) {
                cfg->is_udp = true;
            } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
                int sec = atoi(argv[++i]);
                if (sec <= 0) {
                    printf("iperf: invalid duration\n");
                    free(cfg);
                    return;
                }
                cfg->duration_s = (uint32_t)sec;
                have_dur = true;
            } else {
                printf("usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n");
                free(cfg);
                return;
            }
        }
        if (!have_mode) {
            printf("usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n");
            free(cfg);
            return;
        }
        if (!cfg->is_server && !have_dur) {
            cfg->duration_s = 10U;
        }
        s_iperf_abort = false;
        if (xTaskCreate(&openmac_iperf_task, "openmac_iperf", 4096, cfg, 4, &s_iperf_task) != pdPASS) {
            s_iperf_task = NULL;
            free(cfg);
            printf("iperf: failed to start task\n");
        }
    } else if (strcmp(argv[0], "csi") == 0 && argc >= 2) {
        if (strcmp(argv[1], "on") == 0) {
            const char *ip = (argc >= 3) ? argv[2] : NULL;
            uint16_t port = (argc >= 4) ? (uint16_t)atoi(argv[3]) : AQCI_DEFAULT_UDP_PORT;
            printf("csi on: %s\n", esp_err_to_name(aquila_stream_start(ip, port)));
        } else if (strcmp(argv[1], "off") == 0) {
            printf("csi off: %s\n", esp_err_to_name(aquila_stream_stop()));
        } else if (strcmp(argv[1], "status") == 0) {
            aquila_stream_print_status();
        } else if (strcmp(argv[1], "dump") == 0) {
            uint32_t n = (argc >= 3) ? (uint32_t)atoi(argv[2]) : 5u;
            aquila_stream_request_dump(n);
        } else if (strcmp(argv[1], "gain") == 0 && argc >= 3) {
            if (strcmp(argv[2], "auto") == 0) {
                (void)aquila_stream_set_gain_lock(false, 0);
            } else if (strcmp(argv[2], "lock") == 0 && argc >= 4) {
                (void)aquila_stream_set_gain_lock(true, atoi(argv[3]));
            } else {
                printf("usage: csi gain lock <idx>|auto\n");
            }
        } else if (strcmp(argv[1], "sweep") == 0 && argc >= 3) {
            if (strcmp(argv[2], "ht20") == 0) {
                (void)aquila_stream_set_sweep(AQUILA_SWEEP_HT20);
            } else if (strcmp(argv[2], "ht40") == 0) {
                (void)aquila_stream_set_sweep(AQUILA_SWEEP_HT40);
            } else if (strcmp(argv[2], "off") == 0) {
                (void)aquila_stream_set_sweep(AQUILA_SWEEP_OFF);
            } else {
                printf("usage: csi sweep ht20|ht40|off\n");
            }
        } else if (strcmp(argv[1], "loop") == 0 && argc >= 3) {
            if (strcmp(argv[2], "on") == 0) {
                aquila_stream_set_loop_ccw(true);
            } else if (strcmp(argv[2], "off") == 0) {
                aquila_stream_set_loop_ccw(false);
            } else {
                printf("usage: csi loop on|off\n");
            }
        } else if (strcmp(argv[1], "probe") == 0) {
            bool ht40 = (argc >= 3 && strcmp(argv[2], "ht40") == 0);
            uint32_t cnt = (argc >= 4) ? (uint32_t)atoi(argv[3]) : 4u;
            (void)aquila_stream_send_probe(ht40, cnt);
        } else if (strcmp(argv[1], "rate") == 0 && argc >= 3) {
            uint32_t peer_ms = (uint32_t)atoi(argv[2]);
            uint32_t global_ms = (argc >= 4) ? (uint32_t)atoi(argv[3]) : (peer_ms / 2u);
            aquila_stream_set_rate_limit(peer_ms, global_ms);
        } else if (strcmp(argv[1], "filter") == 0 && argc >= 3) {
            if (strcmp(argv[2], "probe") == 0) {
                aquila_stream_set_filter(AQUILA_FILTER_PROBE);
            } else if (strcmp(argv[2], "ht") == 0) {
                aquila_stream_set_filter(AQUILA_FILTER_HT);
            } else if (strcmp(argv[2], "all") == 0) {
                aquila_stream_set_filter(AQUILA_FILTER_ALL);
            } else {
                printf("usage: csi filter probe|ht|all\n");
            }
        } else if (strcmp(argv[1], "beacon") == 0 && argc >= 3) {
            aquila_stream_set_beacon_ms((uint32_t)atoi(argv[2]));
        } else {
            printf("usage: csi on [ip] [port] | off | status | dump [n] | gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off | rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms>\n");
        }
    } else if (strcmp(argv[0], "ota") == 0 && argc >= 2) {
        if (strcmp(argv[1], "status") == 0) {
            openmac_ota_print_status();
        } else if (strcmp(argv[1], "confirm") == 0) {
            printf("ota confirm: %s\n", esp_err_to_name(openmac_ota_confirm_valid()));
        } else {
            printf("usage: ota status | confirm\n");
        }
    } else if (strcmp(argv[0], "reboot") == 0) {
        printf("rebooting...\n");
        vTaskDelay(pdMS_TO_TICKS(100));
        esp_restart();
    } else {
        printf("unknown command '%s' (type 'help')\n", argv[0]);
    }
}

void openmac_cli_exec_line(const char *line) {
    if (line == NULL || line[0] == '\0') {
        return;
    }
    char copy[160];
    strncpy(copy, line, sizeof(copy) - 1u);
    copy[sizeof(copy) - 1u] = '\0';
    cli_handle_line(copy);
}

static void openmac_cli_task(void *arg) {
    (void)arg;
    char buf[160];
    size_t pos = 0;

    while (true) {
        int ch = getchar();
        if (ch == EOF) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        if (ch == '\r' || ch == '\n') {
            buf[pos] = '\0';
            if (pos > 0) {
                cli_handle_line(buf);
                pos = 0;
            }
        } else if (ch == 0x08 || ch == 0x7f) {
            if (pos > 0) {
                pos--;
            }
        } else if (pos + 1 < sizeof(buf)) {
            buf[pos++] = (char)ch;
        }
    }
}
#endif /* CONFIG_OPENMAC_BENCH_CLI */

void app_main(void) {
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "erasing NVS flash partition (err=0x%x)", ret);
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_LOGI(TAG, "esp32-open-mac starting (PHY version: %s)", get_phy_version_str());

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    openmac_init_mac_addresses();
    ESP_ERROR_CHECK(openmac_netif_start());

    wifi_init_config_t wifi_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wifi_cfg));

#if !CONFIG_OPENMAC_MODE_MESH
    ESP_ERROR_CHECK(esp_wifi_start());
#if (CONFIG_OPENMAC_MODE_STA || CONFIG_OPENMAC_MODE_APSTA) && CONFIG_OPENMAC_STA_AUTO_CONNECT
    if (CONFIG_OPENMAC_STA_SSID[0] != '\0') {
        ESP_ERROR_CHECK(esp_wifi_connect());
    }
#endif
#endif

#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST
    openmac_coex_ble_test_start();
#endif

#if CONFIG_OPENMAC_OTA_ENABLE
    ESP_ERROR_CHECK(openmac_ota_server_start());
#endif

#if CONFIG_OPENMAC_BENCH_CLI
    BaseType_t cli_ok = xTaskCreate(&openmac_cli_task, "openmac_cli", 4096, NULL, 4, NULL);
    assert(cli_ok == pdPASS);
#endif
}
