#ifndef DATA_H
#define DATA_H

#include <curl/curl.h>   // libcurl: does HTTP + TLS for us
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <ncurses.h>
#include <locale.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <net/if.h>

#define PING_URL     "https://speed.cloudflare.com/__down?bytes=0"
#define DOWN_URL     "https://speed.cloudflare.com/__down?bytes=50000000"  // server sends 50 MB
#define UP_URL       "https://speed.cloudflare.com/__up"                   // server accepts any POST data
#define UP_SIZE      (10 * 1000 * 1000)   // we upload 10 MB
#define TEST_SECONDS 8L                   // stop each test after 8s (so slow links don't take forever)

#define msleep(t) usleep((t) * 1000)
#define YA 1
#define NA 0

#define MAX_DEV 32

#define PK_N 200
#define PK_W 120

#define GRAP_COLS 512

typedef enum {
  PKT_PAGE,
  PORT_PAGE

} Wind_mid_page_24;

typedef enum {
  ST1_IDLE,
  ST2_PING,
  ST3_DOWNLOAD,
  ST4_UPLOAD,
  ST5_DONE
} stage_24;

typedef struct {
  volatile double ping_ms;
  volatile double down_mbps;
  volatile double upl_mbps;

} speedtest_res_24;

// xfer_t: private state of ONE transfer for progress()   (was outs_t)
typedef struct {
  volatile double *speed;                  // where to store the live Mbps (was out)
  int is_upload;                           // 1 = upload, 0 = download     (was up)
  double last_time;                        // (was last_t)
  curl_off_t last_bytes;                   // (was last_b)
  volatile int *stop;

} xfer_24;

typedef struct {
  char name[32];
  unsigned long long rx, tx; // total since boot
  double rx_speed, tx_speed; // bytes per sec

} netdev_24;

typedef struct {
  WINDOW *wind_up, *wind_mid;
  netdev_24 dev[MAX_DEV];
  double top_rx, top_tx;  // highest speed seen
  speedtest_res_24 resu;
  double lastsample;               // time of the last sample
  int ndev;                         // how many devices we have
  int sel;                          // selected device index
  volatile int delay;
  Wind_mid_page_24 wind_mid_page;

  char info[12][64];               // cached info lines
  pthread_mutex_t pk_lock;
  pthread_t pk_thread;
  int has_worker;
  pthread_t worker;

  double h_rx[GRAP_COLS], h_tx[GRAP_COLS];   // speed history, newest at the end
  int limit_i; // 0 = auto, 1..6 = fixed limit
  char pk[PK_N][PK_W];     // ring buffer: one line per packet
  int pk_n;                // total lines ever written
  volatile int pk_if;      // interface index to sniff
  volatile int pk_pause;
  int y_scr, x_scr;
  volatile int quit;
  volatile int stop;
  volatile int stage;      // 0 idle, 1 ping, 2 download, 3 upload, 4 done
  int once_check;

} ctx_24;

#endif
