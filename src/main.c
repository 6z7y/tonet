// run: tcc -lcurl -run main.c
//
// WHAT THIS PROGRAM DOES:
//   1. Download test: pull data from Cloudflare, measure how fast it arrives.
//   2. Upload test:   push random data to Cloudflare, measure how fast it leaves.
//   Both show a live speed and a final average.

#include <dirent.h>
#include <ctype.h>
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

#include "DATA.h"
#include "utils.h"

static unsigned long long sys_ull(const char *dev, const char *file) {
  char p[160];
  snprintf(p, sizeof p, "/sys/class/net/%s/%s", dev, file);
  FILE *f = fopen(p, "r");
  unsigned long long v = 0;
  if (f) { if (fscanf(f, "%llu", &v) != 1) v = 0; fclose(f); }
  return v;
}

static void ip4_of(const char *dev, char *out, size_t n) {   // "192.168.1.5/24"
  snprintf(out, n, "-");
  struct ifaddrs *ifa, *p;
  if (getifaddrs(&ifa) != 0) return;
  for (p = ifa; p; p = p->ifa_next)
    if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && !strcmp(p->ifa_name, dev)) {
      char a[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, a, sizeof a);
      int pre = p->ifa_netmask
        ? __builtin_popcount(((struct sockaddr_in *)p->ifa_netmask)->sin_addr.s_addr) : 0;
      snprintf(out, n, "%s/%d", a, pre);
      break;
    }
  freeifaddrs(ifa);
}


static void dns_of(char *out, size_t n) {
  snprintf(out, n, "-");
  FILE *f = fopen("/etc/resolv.conf", "r");
  if (!f) return;
  char l[256], a[64];
  while (fgets(l, sizeof l, f))
    if (sscanf(l, "nameserver %63s", a) == 1) { snprintf(out, n, "%s", a); break; }
  fclose(f);
}

// Tcp: OutSegs and RetransSegs from /proc/net/snmp (system-wide)
static void tcp_snmp(unsigned long long *outseg, unsigned long long *retr) {
  *outseg = *retr = 0;
  FILE *f = fopen("/proc/net/snmp", "r");
  if (!f) return;
  char h[1024], v[1024];
  while (fgets(h, sizeof h, f) && fgets(v, sizeof v, f)) {
    if (strncmp(h, "Tcp:", 4)) continue;
    char *hs, *vs;
    char *ht = strtok_r(h, " \n", &hs), *vt = strtok_r(v, " \n", &vs);
    while ((ht = strtok_r(NULL, " \n", &hs)) && (vt = strtok_r(NULL, " \n", &vs))) {
      if (!strcmp(ht, "OutSegs"))          *outseg = strtoull(vt, NULL, 10);
      else if (!strcmp(ht, "RetransSegs")) *retr   = strtoull(vt, NULL, 10);
    }
    break;
  }
  fclose(f);
}

static void tcp_states(int *est, int *tw) {
  *est = *tw = 0;
  for (int i = 0; i < 2; i++) {
    FILE *f = fopen(i ? "/proc/net/tcp6" : "/proc/net/tcp", "r");
    if (!f) continue;
    char l[512]; unsigned st;
    fgets(l, sizeof l, f);
    while (fgets(l, sizeof l, f))
      if (sscanf(l, " %*d: %*s %*s %x", &st) == 1) {
        if (st == 0x01) (*est)++;
        else if (st == 0x06) (*tw)++;
      }
    fclose(f);
  }
}

static void fmt_count(double v, char *out, size_t n) {       // 1234 -> "1.2k"
  if (v >= 1e6)      snprintf(out, n, "%.1fM", v / 1e6);
  else if (v >= 1e3) snprintf(out, n, "%.1fk", v / 1e3);
  else               snprintf(out, n, "%.0f", v);
}



static const double LIMITS[] = { 10*1024.0, 100*1024.0, 1024.0*1024,
                                 10*1024.0*1024, 100*1024.0*1024, 1024.0*1024*1024 };

static double pick_scale(ctx_24 *ctx, double vmax) {
  // if (ctx->limit_i > 0) return LIMITS[ctx->limit_i - 1];
  // for (int i = 0; i < 6; i++) if (vmax <= LIMITS[i]) return LIMITS[i];
  (void)vmax;

  return LIMITS[ctx->limit_i - 1];
}

// show_mbps(): prints the speed part of a line.
//   not started yet -> "--"      failed (-1) -> "error"      otherwise -> the number
// Always 13 characters wide, so the line never jumps when the value changes.
static void show_mbps(WINDOW *w, double v, int started) {
  if (!started)   wprintw(w, " %7s Mbps", "--");
  else if (v < 0) wprintw(w, " %7s Mbps", "error");
  else {
    wattron(w, A_BOLD);
    wprintw(w, " %7.2f Mbps", v);
    wattroff(w, A_BOLD);
  }
}
// return time now (double type)
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;   // seconds + nanoseconds
}

// discard(): called by libcurl every time download data arrives.
// WHY: we only want to MEASURE the speed, not save the data, so we throw it away.
// Returning the same size tells libcurl "I handled all of it".
static size_t discard(void *p, size_t s, size_t n, void *u) {
    (void)p; (void)u;    // unused, this stops compiler warnings
    return s * n;
}

// progress(): called by libcurl many times during the transfer.
// JOB: every 200 ms, calculate the speed and print it on the same line (live speed).
// Parameters: dn = bytes downloaded so far, un = bytes uploaded so far.
static int progress(void *p, curl_off_t dt, curl_off_t dn, curl_off_t ut, curl_off_t un) {
    (void)dt; (void)ut;
  xfer_24 *s = p;
  if (*s->stop) return 1;

    // Step 1: skip if less than 200 ms passed (otherwise the screen flickers)
    double t = now();
    if (t - s->last_time < 0.2) return 0;

    // Step 2: pick the right counter (upload or download)
    curl_off_t b = s->is_upload ? un : dn;

    // Step 3: speed = new bytes / elapsed time. 
    //   * 8       -> bytes to bits
    //   / 1e6     -> bits to megabits (Mbps)
    *s->speed = (b - s->last_bytes) * 8 / (t - s->last_time) / 1e6;

    // Step 5: remember this point for the next window
    s->last_time = t;
    s->last_bytes = b;
    return 0;            // 0 = continue (non-zero would cancel the transfer)
}

void*
 ping_run(void *arg)
{
  ctx_24 *ctx = arg;

  CURL *c = curl_easy_init();
  if (!c) { ctx->resu.upl_mbps = -1; return NULL; }

  curl_easy_setopt(c, CURLOPT_URL, PING_URL);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, discard);
  curl_easy_perform(c);                      // first: open connection
  for (int i=0; i<5 && !ctx->stop; i++) {
    double t;
    curl_easy_perform(c); // reused connection = ~RTT
    curl_easy_getinfo(c, CURLINFO_STARTTRANSFER_TIME, &t);
    ctx->resu.ping_ms = t * 1000;
    msleep(200);
  }
  curl_easy_cleanup(c);
  return NULL;
}

void*
 upload_run(void *arg)
{
  ctx_24 *ctx = arg;

        // Upload: make 10 MB of random bytes.
        // WHY random: random data can't be compressed, so the real amount sent is what we count.
  char *buf = malloc(UP_SIZE);
  if (!buf) { ctx->resu.upl_mbps = -1; return NULL; }
  for (int i = 0; i < UP_SIZE; i++) buf[i] = rand() & 0xff;

  CURL *c = curl_easy_init();
  if (!c) { ctx->resu.upl_mbps = -1; return NULL; }

  curl_easy_setopt(c, CURLOPT_URL, UP_URL);
  curl_easy_setopt(c, CURLOPT_POSTFIELDS, buf);              // data to send (POST)
  curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)UP_SIZE); // how many bytes

  // Step 3: prepare the live progress
  double t = now();
  xfer_24 s = { &ctx->resu.upl_mbps, 1, t, 0, &ctx->stop };
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, discard);    // throw away received data
  curl_easy_setopt(c, CURLOPT_TIMEOUT, TEST_SECONDS);     // hard stop after 8s
  curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);            // 0 = turn progress ON
  curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress);// our function to call
  curl_easy_setopt(c, CURLOPT_XFERINFODATA, &s);          // what to pass to it

  // Step 4: run the transfer. This blocks until it finishes or times out.
  CURLcode r = curl_easy_perform(c);

  // Step 5: print the final result.
  // TIMEDOUT is OK: it just means the 8s limit stopped the test, and we still have valid bytes.
  if (r == CURLE_OK || r == CURLE_OPERATION_TIMEDOUT) {
      curl_off_t bytes, usec;
      // total bytes moved + total time in microseconds, both from libcurl
      curl_easy_getinfo(c, CURLINFO_SIZE_UPLOAD_T, &bytes);
      curl_easy_getinfo(c, CURLINFO_TOTAL_TIME_T, &usec);
      // bits / microseconds = Mbps directly
    if ( usec > 0) ctx->resu.upl_mbps = bytes * 8.0 / usec;
  }
  else {
    ctx->resu.upl_mbps = -1;
  }

  // Step 6: clean up
  curl_easy_cleanup(c);
  free(buf);

  return NULL;
}

void*
 download_run(void *arg)
{
  ctx_24 *ctx = arg;

  CURL *c = curl_easy_init();   // Step 1: create a libcurl "handle" (one connection/request)
  if (!c) { ctx->resu.upl_mbps = -1; return NULL; }

    // Step 2: set up what to do
    // Download: just GET the URL, the server sends 50 MB.
    curl_easy_setopt(c, CURLOPT_URL, DOWN_URL);

    // Step 3: prepare the live progress
    double t = now();
    xfer_24 s = { &ctx->resu.down_mbps, 0, t, 0, &ctx->stop };
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, discard);    // throw away received data
    curl_easy_setopt(c, CURLOPT_TIMEOUT, TEST_SECONDS);     // hard stop after 8s
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);            // 0 = turn progress ON
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, progress);// our function to call
    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &s);          // what to pass to it

    // Step 4: run the transfer. This blocks until it finishes or times out.
    CURLcode r = curl_easy_perform(c);

    // Step 5: print the final result.
    // TIMEDOUT is OK: it just means the 8s limit stopped the test, and we still have valid bytes.
    if (r == CURLE_OK || r == CURLE_OPERATION_TIMEDOUT) {
        curl_off_t bytes, usec;
        // total bytes moved + total time in microseconds, both from libcurl
        curl_easy_getinfo(c, CURLINFO_SIZE_DOWNLOAD_T, &bytes);
        curl_easy_getinfo(c, CURLINFO_TOTAL_TIME_T, &usec);
        if (usec > 0) ctx->resu.down_mbps = bytes * 8.0 / usec;
    } else {
      ctx->resu.down_mbps = -1;
    }

    // Step 6: clean up
    curl_easy_cleanup(c);

  return NULL;
}



static void *test_run(void *arg)
{
  ctx_24 *ctx = arg;
  ctx->stage = 1;
  ping_run(ctx);
  if (!ctx->stop) {
    ctx->stage = 2;
    download_run(ctx);
  }
  if (!ctx->stop) {
    ctx->stage = 3;
    upload_run(ctx);
  }
  ctx->stage = 4;
  return NULL;
}


// read '/proc/net/dev' and get outputs
static int
  get_netdev(netdev_24 *d)
{
  FILE *f = fopen("/proc/net/dev", "r");
  if (!f) return 0;
  char line[256];
  int n = 0;

  // skip first 2 line headers
  fgets(line, sizeof line, f);
  fgets(line, sizeof line, f);

  while (n < MAX_DEV && fgets(line, sizeof line, f)) {
    char *colon = strchr(line, ':'); // name: nums ...
    if (!colon) continue;
    *colon = '\0';
    char *name = line;
    while (*name == ' ') name++; // remove leading spaces
    strncpy(d[n].name, name, sizeof d[n].name - 1);
    d[n].name[sizeof d[n].name - 1] = '\0';
    // 1st number = rx bytes, skip 7, the 9th = tx bytes
    if (sscanf(colon + 1, "%llu %*u %*u %*u %*u %*u %*u %*u %llu", &d[n].rx, &d[n].tx) == 2) n++;
  }
  fclose(f);
  return n;
}

// fmt_size(): 11685018082 -> "10.9G". Used for both speeds (per second) and totals.
static void fmt_size(double b, char *out, size_t n) {
  const char *u[] = { "B", "K", "M", "G" };
  int i = 0;
  while (b >= 1024 && i < 3) { b /= 1024; i++; }
  snprintf(out, n, "%.1f%s", b, u[i]);
}

static void sys_read(const char *dev, const char *file, char *out, size_t n) {
  char p[128];
  snprintf(p, sizeof p, "/sys/class/net/%s/%s", dev, file);
  FILE *f = fopen(p, "r");
  if (!f || !fgets(out, n, f)) snprintf(out, n, "-");
  out[strcspn(out, "\n")] = 0;
  if (f) fclose(f);
}


static void gw_of(const char *dev, char *out, size_t n) {
  snprintf(out, n, "-");
  FILE *f = fopen("/proc/net/route", "r");
  if (!f) return;
  char line[256], ifn[32];
  unsigned dst, gw;
  fgets(line, sizeof line, f);                      // skip header
  while (fgets(line, sizeof line, f))
    if (sscanf(line, "%31s %x %x", ifn, &dst, &gw) == 3 && dst == 0 && !strcmp(ifn, dev)) {
      struct in_addr a; a.s_addr = gw;
      inet_ntop(AF_INET, &a, out, n);
      break;
    }
  fclose(f);
}

static void load_ports(ctx_24 *c) {
  FILE *f;
  char line[512];
  
  pthread_mutex_lock(&c->pk_lock);
  c->pk_n = 0;

  // 1. Build Process Map (Inode -> Process Name)
  typedef struct { unsigned long inode; char name[32]; } proc_map_t;
  proc_map_t pmap[2048];
  int pmap_n = 0;

  DIR *dir = opendir("/proc");
  if (dir) {
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL && pmap_n < 2048) {
      if (!isdigit(entry->d_name[0])) continue;
      
      char comm_path[64], pname[32] = "?";
      snprintf(comm_path, sizeof comm_path, "/proc/%s/comm", entry->d_name);
      FILE *cf = fopen(comm_path, "r");
      if (cf) { fgets(pname, sizeof pname, cf); pname[strcspn(pname, "\n")] = 0; fclose(cf); }

      char fd_path[64], target[128];
      snprintf(fd_path, sizeof fd_path, "/proc/%s/fd", entry->d_name);
      DIR *fd_dir = opendir(fd_path);
      if (fd_dir) {
        struct dirent *fd_entry;
        while ((fd_entry = readdir(fd_dir)) != NULL) {
          char link_path[256];
          snprintf(link_path, sizeof link_path, "%s/%s", fd_path, fd_entry->d_name);
          ssize_t len = readlink(link_path, target, sizeof(target) - 1);
          if (len > 0) {
            target[len] = '\0';
            unsigned long inode;
            if (sscanf(target, "socket:[%lu]", &inode) == 1) {
              pmap[pmap_n].inode = inode;
              snprintf(pmap[pmap_n].name, 32, "%s", pname);
              pmap_n++;
            }
          }
        }
        closedir(fd_dir);
      }
    }
    closedir(dir);
  }

  // 2. Read TCP and TCP6
  // 2. Read TCP only (IPv4)
  f = fopen("/proc/net/tcp", "r");
  if (f) {
    fgets(line, sizeof line, f); // skip header

    while (fgets(line, sizeof line, f) && c->pk_n < PK_N) {
      unsigned int sl, local_port, rem_port, state, tx_q, rx_q;
      char local_ip_hex[64];

      int parsed = sscanf(line, "%u: %63[0-9A-Fa-f]:%X %*[0-9A-Fa-f]:%X %X %X:%X",
               &sl, local_ip_hex, &local_port, &rem_port, &state, &tx_q, &rx_q);

      if (parsed < 7) continue;
      if (state != 0x0A) continue; // Only LISTEN

      // Extract inode (10th field)
      unsigned long inode = 0;
      char *p = line;
      for (int i = 0; i < 9; i++) {
          p = strchr(p, ' ');
          if (!p) break;
          p++;
      }
      if (p) sscanf(p, "%lu", &inode);

      char ip_str[INET_ADDRSTRLEN] = {0};
      unsigned int addr = strtoul(local_ip_hex, NULL, 16);
      snprintf(ip_str, sizeof ip_str, "%u.%u.%u.%u",
               addr & 0xFF, (addr >> 8) & 0xFF,
               (addr >> 16) & 0xFF, (addr >> 24) & 0xFF);

      char pname[32] = "-";
      for (int i = 0; i < pmap_n; i++) {
        if (pmap[i].inode == inode) { snprintf(pname, 32, "%s", pmap[i].name); break; }
      }

      snprintf(c->pk[c->pk_n], PK_W, "TCP LISTEN %s:%u %s %u %u",
               ip_str, local_port, pname, rx_q, tx_q);
      c->pk_n++;
    }
    fclose(f);
  }

  pthread_mutex_unlock(&c->pk_lock);
}

static void info_update(ctx_24 *ctx) {
  if (ctx->ndev == 0) return;
  const char *dev = ctx->dev[ctx->sel].name;

  // throttle to 1 Hz, but refresh at once when the device changes
  static char last_dev[32];
  static double last_t;
  static unsigned long long p_rxp, p_txp, p_rxe, p_txe, p_seg, p_ret;
  int changed = strcmp(last_dev, dev) != 0;
  double t = now(), dt = t - last_t;
  if (!changed && dt < 1.0) return;

  char st[32], du[16], sp[32], mac[32], mtu[16], ip4[48], gw[48], dns[64];
  sys_read(dev, "operstate", st, sizeof st);
  sys_read(dev, "duplex", du, sizeof du);
  sys_read(dev, "speed", sp, sizeof sp);
  sys_read(dev, "address", mac, sizeof mac);
  sys_read(dev, "mtu", mtu, sizeof mtu);
  ip4_of(dev, ip4, sizeof ip4);
  gw_of(dev, gw, sizeof gw);
  dns_of(dns, sizeof dns);

  // 0: state + link speed/duplex (wifi has no speed file -> just state)
  int s = atoi(sp);
  if (s > 0 && strcmp(du, "-")) snprintf(ctx->info[0], 64, "State:   %s %dM %s", st, s, du);
  else                          snprintf(ctx->info[0], 64, "State:   %s", st);
  snprintf(ctx->info[1], 64, "IPv4:    %s", ip4);
  snprintf(ctx->info[2], 64, "Gateway: %s", gw);
  snprintf(ctx->info[3], 64, "DNS:     %s", dns);
  snprintf(ctx->info[4], 64, "MAC:     %s", mac);

  // 6: wifi signal if wireless, else MTU
  char wpath[96];
  snprintf(wpath, sizeof wpath, "/sys/class/net/%s/wireless", dev);
  int is_wifi = access(wpath, F_OK) == 0;
  snprintf(ctx->info[5], 64, "MTU:     %s", mtu);
  if (is_wifi) {
    FILE *wf = fopen("/proc/net/wireless", "r");
    if (wf) {
      char line[256], key[40];
      snprintf(key, sizeof key, "%s:", dev);
      fgets(line, sizeof line, wf); fgets(line, sizeof line, wf);
      while (fgets(line, sizeof line, wf)) {
        char *c = strstr(line, key);
        if (!c) continue;
        float q, l;
        if (sscanf(c + strlen(key), " %*x %f %f", &q, &l) == 2)
          snprintf(ctx->info[6], 64, "Signal:  %.0f dBm (%.0f%%)", l, q / 70 * 100);
        break;
      }
      fclose(wf);
    }
  }
}

// returns the old sample of device `name`, or NULL if it is new
static netdev_24 *dev_find(ctx_24 *ctx, const char *name) {
  for (int j = 0; j < ctx->ndev; j++)
    if (!strcmp(ctx->dev[j].name, name)) return &ctx->dev[j];

  return NULL;
}

// push one new value at the end, everything else slides left
static void hist_push(double *h, double v) {
  memmove(h, h + 1, (GRAP_COLS - 1) * sizeof(double));
  h[GRAP_COLS - 1] = v;
}

// fn for get per sec of speed
// speed = bytes changed / seconds
static void get_speed_persec(netdev_24 *cur, const netdev_24 *old, double dt) {
  if (!old || dt <= 0) return;                     // new device or no time passed
  if (cur->rx < old->rx || cur->tx < old->tx) return;  // counter reset
  cur->rx_speed = (cur->rx - old->rx) / dt;
  cur->tx_speed = (cur->tx - old->tx) / dt;
}

// dots filled from the split line outward. bit order = which dot lights first
static const int UPL[4] = {0x40,0x04,0x02,0x01}, UPR[4] = {0x80,0x20,0x10,0x08}; // grow up
static const int DNL[4] = {0x01,0x02,0x04,0x40}, DNR[4] = {0x08,0x10,0x20,0x80}; // grow down

static void braille(WINDOW *w, int y, int x, int bits) {
  char s[4] = { (char)0xE2, (char)(0xA0 | (bits >> 6)), (char)(0x80 | (bits & 0x3F)), 0 };
  mvwaddstr(w, y, x, s);   // U+2800 + bits, written as UTF-8
}

static void drawind_mids(WINDOW *w, ctx_24 *c) {
  werase(w);
  box(w, 0, 0);

  int y, wd;
  getmaxyx(w, y, wd);

  // Update Header based on page
  wattron(w, A_BOLD);
  if (c->wind_mid_page == PKT_PAGE) {
    mvwprintw(w, 0, 2, "    Packets L> ");
  } else if (c->wind_mid_page == PORT_PAGE) {
    mvwprintw(w, 0, 2, " <H Packets    ");
  }
  wattroff(w, A_BOLD);

  // Ports page
  if (c->wind_mid_page == PORT_PAGE) {
    mvwprintw(w, 1, 2, "PROTO STATE     RECV-Q SEND-Q  LOCAL ADDRESS:PORT          PROCESS");
    mvwhline(w, 2, 1, ACS_HLINE, wd - 2);

    int start_y = 3;
    pthread_mutex_lock(&c->pk_lock);
    int cnt = c->pk_n < (y - 4) ? c->pk_n : (y - 4);

    for (int i = 0; i < cnt; i++) {
      char *line = c->pk[i];
      char proto[8], state[16], addr[64], proc[32];
      unsigned int rxq, txq;

      if (sscanf(line, "%7s %15s %63s %31s %u %u",
                 proto, state, addr, proc, &rxq, &txq) == 6) {
        wattron(w, COLOR_PAIR(2));
        mvwprintw(w, start_y + i, 2, "%-4s", proto);
        wattroff(w, COLOR_PAIR(2));

        wattron(w, COLOR_PAIR(1));
        mvwprintw(w, start_y + i, 7, "%-8s", state);
        wattroff(w, COLOR_PAIR(1));

        wattron(w, COLOR_PAIR(6));
        mvwprintw(w, start_y + i, 16, "%-6u %-6u", rxq, txq);
        wattroff(w, COLOR_PAIR(6));

        mvwprintw(w, start_y + i, 30, "%-28s", addr);

        wattron(w, A_BOLD);
        mvwprintw(w, start_y + i, 60, "%s", proc);
        wattroff(w, A_BOLD);
      }
    }
    pthread_mutex_unlock(&c->pk_lock);
    return;
  }

  // Packets column headers
  if (wd > 70) {
    mvwprintw(w, 1, 2, "TIME      DIR PROTO          SRC                      DST             TTL  LEN");
    mvwhline(w, 2, 1, ACS_HLINE, wd - 2);
  }

  int start_y = (wd > 70) ? 3 : 1;
  int rows = y - start_y - 1;

  pthread_mutex_lock(&c->pk_lock);
  int cnt = c->pk_n < rows ? c->pk_n : rows;
  if (cnt > PK_N) cnt = PK_N;

  for (int i = 0; i < cnt; i++) {
    char *line = c->pk[(c->pk_n - cnt + i) % PK_N];
    int row = start_y + i;

    char tm[16], dir[8], proto[8], src[64], dst[64];
    int ttl, len;

    if (sscanf(line, "%15s %7s %7s %63s -> %63s %d %dB",
               tm, dir, proto, src, dst, &ttl, &len) == 7) {

      int col = 2;

      // 1. Time
      wattron(w, COLOR_PAIR(6));
      mvwprintw(w, row, col, "%s", tm);
      wattroff(w, COLOR_PAIR(6));
      col += 11;

      // 2. Direction
      if (strcmp(dir, "TX") == 0) wattron(w, COLOR_PAIR(3));
      else wattron(w, COLOR_PAIR(1));
      mvwprintw(w, row, col, "%s", dir);
      wattroff(w, COLOR_PAIR(3));
      wattroff(w, COLOR_PAIR(1));
      col += 4;

      // 3. Protocol
      if (strcmp(proto, "TCP") == 0) wattron(w, COLOR_PAIR(2));
      else if (strcmp(proto, "UDP") == 0) wattron(w, COLOR_PAIR(5));
      else wattron(w, COLOR_PAIR(7));
      mvwprintw(w, row, col, "%-4s", proto);
      wattroff(w, COLOR_PAIR(2));
      wattroff(w, COLOR_PAIR(5));
      wattroff(w, COLOR_PAIR(7));
      col += 6;

      // 4. Source IP
      mvwprintw(w, row, col, "%-22s", src);
      col += 22;

      // 5. Arrow
      wattron(w, COLOR_PAIR(6));
      mvwprintw(w, row, col, "->");
      wattroff(w, COLOR_PAIR(6));
      col += 5;

      // 6. Destination IP
      mvwprintw(w, row, col, "%-22s", dst);
      col += 23;

      // 7. TTL + LEN
      if (col + 20 < wd) {
        wattron(w, A_BOLD);
        mvwprintw(w, row, col, "%-3d %dB", ttl, len);
        wattroff(w, A_BOLD);
      }
    } else {
      wattron(w, COLOR_PAIR(6));
      mvwprintw(w, row, 2, "%.*s", wd - 4, line);
      wattroff(w, COLOR_PAIR(6));
    }
  }
  pthread_mutex_unlock(&c->pk_lock);
}

static void pk_push(ctx_24 *c, const char *s) {
  pthread_mutex_lock(&c->pk_lock);
  snprintf(c->pk[c->pk_n % PK_N], PK_W, "%s", s);
  c->pk_n++;
  pthread_mutex_unlock(&c->pk_lock);
}

static void *sniff_run(void *arg) {
  ctx_24 *c = arg;
  int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) { pk_push(c, "need root: run with sudo"); return NULL; }
  struct timeval tv = {0, 200000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

  static unsigned char buf[65536];
  int cur = 0;
  int logged_err = 0;

  while (!c->quit) {
    int want = c->pk_if;
    if (want > 0 && want != cur) {
      struct sockaddr_ll a = {0};
      a.sll_family = AF_PACKET;
      a.sll_protocol = htons(ETH_P_ALL);
      a.sll_ifindex = want;
      if (bind(fd, (struct sockaddr *)&a, sizeof a) == 0) {
        cur = want;
        logged_err = 0;
        pk_push(c, "--- sniffing started ---");
      } else if (!logged_err) {
        pk_push(c, "bind failed (need sudo + CAP_NET_RAW)");
        logged_err = 1;
      }
    }
    if (!cur) { msleep(200); continue; }

    struct sockaddr_ll pa; socklen_t al = sizeof pa;
    int n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&pa, &al);
    if (n < 14 || c->pk_pause) continue;                   // timeout or paused

    char tm[16], line[PK_W];
    time_t t = time(NULL); struct tm lt; localtime_r(&t, &lt);
    strftime(tm, sizeof tm, "%H:%M:%S", &lt);
    const char *dir = pa.sll_pkttype == PACKET_OUTGOING ? "TX" : "RX";
    int type = buf[12] << 8 | buf[13];

    if (type != 0x0800 || n < 34) continue;

    struct iphdr *ip = (struct iphdr *)(buf + 14);
    char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, s, sizeof s);
    inet_ntop(AF_INET, &ip->daddr, d, sizeof d);
    
    int hl = ip->ihl * 4;
    const char *proto_name = "IP";
    char sport[8] = "", dport[8] = "";
    
    if (ip->protocol == 6 || ip->protocol == 17) {
      proto_name = (ip->protocol == 6) ? "TCP" : "UDP";
      if (n >= 14 + hl + 4) {
        unsigned char *l4 = buf + 14 + hl;
        snprintf(sport, sizeof sport, ":%u", l4[0] << 8 | l4[1]);
        snprintf(dport, sizeof dport, ":%u", l4[2] << 8 | l4[3]);
      }
    }
    
    snprintf(line, sizeof line, "%s %s %-4s %s%s -> %s%s %d %dB", 
             tm, dir, proto_name, s, sport, d, dport, ip->ttl, n); 

    pk_push(c, line);
  }
  close(fd);
  return NULL;
}

static void draw_speedtest(WINDOW *w, ctx_24 *ctx, int y) {
  const char *st[] = {"press [s] to start", "ping...", "download...", "upload...", "done"};
  int h, x;
  getmaxyx(w, h, x);
  // mvwhline(w, y - 1, 1, ACS_HLINE, x - 2);

  wattron(w, COLOR_PAIR(4) | A_BOLD);
  mvwprintw(w, y, 2, "Speed Test>");
  wattroff(w, COLOR_PAIR(4) | A_BOLD);

  mvwprintw(w, y, 16, "P: ");
  if (ctx->stage >= ST2_PING) wprintw(w, "%.1f ms", ctx->resu.ping_ms);
  else wprintw(w, "--");

  // download
  wattron(w, COLOR_PAIR(1) | A_BOLD);
  mvwprintw(w, y, 29, "↓: ");
  wattroff(w, COLOR_PAIR(1) | A_BOLD);
  show_mbps(w, ctx->resu.down_mbps, ctx->stage >= ST3_DOWNLOAD);

  // upload
  wattron(w, COLOR_PAIR(2) | A_BOLD);
  mvwprintw(w, y, 49, "↑: ");
  wattroff(w, COLOR_PAIR(2) | A_BOLD);
  show_mbps(w, ctx->resu.upl_mbps, ctx->stage >= ST4_UPLOAD);

  if (y + 2 < h - 1) {
    mvwprintw(w, y + 2, 2, "%s", ctx->stage >= ST1_IDLE && ctx->stage <= ST5_DONE ? st[ctx->stage] : "unknown");
  }
}

static void draw_wind_up(WINDOW *w, ctx_24 *ctx) {
  werase(w);
  if (!ctx->ndev) return;
  netdev_24 *d = &ctx->dev[ctx->sel];

  int s_y, s_x;
  getmaxyx(w, s_y, s_x);

  int has_left = ctx->sel > 0;
  int has_right = ctx->sel < ctx->ndev - 1;

  // title row
  mvwprintw(w, 0, 2, "netdev [%d/%d] ", ctx->sel + 1, ctx->ndev );
  wprintw(w, "%s", has_left ? "<h " : "   ");
  wattron(w, A_REVERSE);
  wprintw(w, " %s ", d->name);
  wattroff(w, A_REVERSE);
  wprintw(w, "%s ", has_right ? " l>" : "");
  mvwprintw(w, 0, s_x-6, "%dms",  ctx->delay);

  // layout definition
  int infow  = 28;                   // width of the Info text column
  int speedw = 22;                   // width of the Speed text column

  //  if (infow + speedw + 10 > s_x) {
  //     infow = (s_x / 2) - 2;
  //     speedw = (s_x / 2) - 2;
  // } 

  int ix = s_x - infow - 2;           // Info starts here (far right)
  int sx = ix - speedw - 1;          // Speed starts here (left of Info)
  
  // adding spaces between infos and graph
  int sep_x = ix - 2;

  for (int y = 1; y < 12; y++) {
      mvwaddch(w, y, sep_x, ACS_VLINE);
  }

  int gx = 2;                        // Graph starts near the left
  int lx = sx - 1;                   // Labels are right before Speed
  int gw = lx - gx - 1;              // Graph width
  if (gw > GRAP_COLS / 2) gw = GRAP_COLS / 2;

  if (gw < 10 || s_y < 9) return;      
  int speed_y = s_y - 2;               

  // --- Draw Info Text (Far Right) ---
  int y = 1;
  for (int i = 0; i < 11; i++) {
    mvwprintw(w, y++, ix, "%.*s", infow, ctx->info[i]);
  }

  // --- Draw Speed Stats (Middle Right) ---
  char s1[16], s2[16], s3[16];
  int sy = 2; // start at the same top line as info
  
  wattron(w, COLOR_PAIR(1) | A_BOLD);
  mvwprintw(w, sy++, sx, "↓ download");
  wattroff(w, COLOR_PAIR(1) | A_BOLD);
  
  fmt_size(d->rx_speed, s1, sizeof s1);
  fmt_size(ctx->top_rx, s2, sizeof s2);
  fmt_size((double)d->rx, s3, sizeof s3);
  mvwprintw(w, sy++, sx, "  Speed: %5s/s", s1);
  mvwprintw(w, sy++, sx, "  Top:   %5s/s", s2);
  mvwprintw(w, sy++, sx, "  Total: %6s", s3);
  
  sy++; // spacing
  
  wattron(w, COLOR_PAIR(2) | A_BOLD);
  mvwprintw(w, sy++, sx, "↑ upload");
  wattroff(w, COLOR_PAIR(2) | A_BOLD);
  
  fmt_size(d->tx_speed, s1, sizeof s1);
  fmt_size(ctx->top_tx, s2, sizeof s2);
  fmt_size((double)d->tx, s3, sizeof s3);
  mvwprintw(w, sy++, sx, "  Speed: %5s/s", s1);
  mvwprintw(w, sy++, sx, "  Top:   %5s/s", s2);
  mvwprintw(w, sy++, sx, "  Total: %6s", s3);

  // --- Draw Graph (Left Side) ---
  int graph_top = 1;                 
  int inner = speed_y - graph_top;
  
  if (inner >= 7) {
    int half  = (inner - 1) / 2;
    if (half > 5) half = 5; // cap height so it doesn't stretch too far

    int top_l = graph_top;             
    int mid   = graph_top + half;      
    int bot_l = mid + half;            

    double vmax = 0;
    int start = GRAP_COLS - 2*gw;
    for (int x = start; x < GRAP_COLS; x++) {
        if (ctx->h_rx[x] > vmax) vmax = ctx->h_rx[x];
        if (ctx->h_tx[x] > vmax) vmax = ctx->h_tx[x];
    }
    double scale = pick_scale(ctx, vmax);

    mvwhline(w, mid, gx, ACS_HLINE, gw);
    wattron(w, A_DIM);
    for (int x = 0; x < gw; x++) {
      mvwaddstr(w, top_l, gx + x, x % 2 ? " " : "┄");
      mvwaddstr(w, bot_l, gx + x, x % 2 ? " " : "┄");
    }
    wattroff(w, A_DIM);

    char lab[16];
    fmt_size(scale, lab, sizeof lab);
    mvwprintw(w, top_l, lx, "%s", lab);
    mvwprintw(w, bot_l, lx, "%s", lab);
    mvwprintw(w, mid, lx, "●");

    for (int x = 0; x < gw; x++) {
      int i0 = GRAP_COLS - 2*gw + 2*x;
      for (int side = 0; side < 2; side++) {
        const int *L = side ? DNL : UPL, *R = side ? DNR : UPR;
        const double *hs = side ? ctx->h_tx : ctx->h_rx;
        double val_a = hs[i0];
        double val_b = hs[i0 + 1];
        if (val_a > scale) val_a = scale;
        if (val_b > scale) val_b = scale;

        double da = val_a / scale * half * 4 - 4;
        double db = val_b / scale * half * 4 - 4;
        wattron(w, COLOR_PAIR(side ? 2 : 1));
        for (int r = 0; r < half; r++) {
          int na = (int)da - 4 * r, nb = (int)db - 4 * r;
          if (na > 4) na = 4;
          if (nb > 4) nb = 4;
          int bits = 0;
          for (int k = 0; k < na; k++) bits |= L[k];
          for (int k = 0; k < nb; k++) bits |= R[k];
          if (bits) braille(w, side ? mid + 1 + r : mid - 1 - r, gx + x, bits);
        }
        wattroff(w, COLOR_PAIR(side ? 2 : 1));
      }
    }
  }

  draw_speedtest(w, ctx, speed_y);
}

static void draw_all(ctx_24 *ctx) {
  if (!ctx->wind_up || !ctx->wind_mid) return; // checking if any window is NULL

  draw_wind_up(ctx->wind_up, ctx);
  drawind_mids(ctx->wind_mid, ctx);
  
  wnoutrefresh(ctx->wind_up);
  wnoutrefresh(ctx->wind_mid);
  doupdate();
}

static void hist_reset(ctx_24 *ctx) {
  memset(ctx->h_rx, 0, sizeof ctx->h_rx);
  memset(ctx->h_tx, 0, sizeof ctx->h_tx);
  ctx->top_rx = ctx->top_tx = 0;
}

// build and initialize the terminal layout
static void
  layout(ctx_24 *ctx)
{
  int rows, cols;
  getmaxyx(stdscr, rows, cols);

  if (ctx->wind_up)   delwin(ctx->wind_up);
  if (ctx->wind_mid)   delwin(ctx->wind_mid);
  ctx->wind_up = ctx->wind_mid = NULL;
  erase(); refresh();

  if (rows < 32 || cols < 90) {
    mvprintw(rows / 2, cols / 2 - 29, "Terminal too small (%dx%d). Need 90x32.", cols, rows);
    refresh();
    return;
  }

  int top_h = rows * 41 / 100;
  if (top_h < 14) top_h = 14;
  int bot_h = rows - top_h;

  ctx->wind_up   = newwin(top_h, cols, 0, 0);
  ctx->wind_mid   = newwin(bot_h, cols, top_h, 0);
}

static void
  control_handle(ctx_24 *ctx, int ch)
{
  if (ch == 'H') ctx->wind_mid_page = PKT_PAGE;
  if (ch == 'L') {
    ctx->wind_mid_page = PORT_PAGE;
    load_ports(ctx);
  }

  if (ch == 'p') {
    if (ctx->wind_mid_page == PORT_PAGE) {
        load_ports(ctx); // Refresh the port list immediately
    } else {
        // Clear screen so old ports don't show up as packets
        pthread_mutex_lock(&ctx->pk_lock); 
        ctx->pk_n = 0; 
        pthread_mutex_unlock(&ctx->pk_lock);
    }
  }
  if (ch == 'a') {
    ctx->limit_i++;   // 10K, 100K, 1M ...
    if (ctx->limit_i > 6) ctx->limit_i = 1;
  }
  if (ch == 's') {
    if (ctx->stage == ST1_IDLE || ctx->stage == ST5_DONE) {
      if (ctx->has_worker) pthread_join(ctx->worker, NULL);
      ctx->resu = (speedtest_res_24){0};
      ctx->stage = ST2_PING;
      pthread_create(&ctx->worker, NULL, test_run, ctx);
      ctx->has_worker = 1;
    }
  }

  if (ch == 'h' && ctx->sel > 0) {
      ctx->sel--; hist_reset(ctx); info_update(ctx);
      ctx->pk_if = if_nametoindex(ctx->dev[ctx->sel].name);
      pk_push(ctx, format("switched interface to [%s]", ctx->dev[ctx->sel].name));
  }
  if (ch == 'l' && ctx->sel < ctx->ndev - 1) {
      ctx->sel++; hist_reset(ctx); info_update(ctx);
      ctx->pk_if = if_nametoindex(ctx->dev[ctx->sel].name);
      pk_push(ctx, format("switched interface to [%s]", ctx->dev[ctx->sel].name));
  }

  if (ch == KEY_RESIZE) layout(ctx);
  // if (ch == 'h' && ctx->sel > 0)              { ctx->sel--; hist_reset(ctx); }
  // if (ch == 'l' && ctx->sel < ctx->ndev - 1)  { ctx->sel++; hist_reset(ctx); }

  if (ch == '-') { ctx->delay -= 50; if (ctx->delay < 50)   ctx->delay = 50; }
  if (ch == '+') { ctx->delay += 50; if (ctx->delay > 15000) ctx->delay = 15000; }

  if (ch == 'q') {
    ctx->stop = 1;
    ctx->quit = 1;
  }
}


static void netdev_check(ctx_24 *ctx)
{
  netdev_24 devs[MAX_DEV] = {0};
  int n = get_netdev(devs);

  double t = now();
  double diff = t - ctx->lastsample;

  for (int i = 0; i < n; i++)
    get_speed_persec(&devs[i], dev_find(ctx, devs[i].name), diff);

  memcpy(ctx->dev, devs, sizeof devs[0] * n);
  ctx->ndev = n;
  ctx->lastsample = t;

  if (n <= 0) return;

  // First run: select the most active interface (ignore lo)
  if (!ctx->once_check) {
    int best = 0;
    unsigned long long best_sum = 0;

    for (int i = 0; i < n; i++) {
      if (strcmp(devs[i].name, "lo") == 0) continue; // Ignore loopback

      unsigned long long sum = devs[i].rx + devs[i].tx;
      if (sum > best_sum) {
        best_sum = sum;
        best = i;
      }
    }

    ctx->sel = best;
    ctx->once_check = 1;
    info_update(ctx);
  }

  if (ctx->sel >= n) ctx->sel = n - 1;

  netdev_24 *d = &ctx->dev[ctx->sel];

  if (ctx->pk_if != (int)if_nametoindex(d->name))
    ctx->pk_if = if_nametoindex(d->name);

  hist_push(ctx->h_rx, d->rx_speed);
  hist_push(ctx->h_tx, d->tx_speed);

  if (d->rx_speed > ctx->top_rx) ctx->top_rx = d->rx_speed;
  if (d->tx_speed > ctx->top_tx) ctx->top_tx = d->tx_speed;
}

int
  main(void)
{
  // first initilize
  ctx_24 ctx = {0}; // initlize the context
  init_first(&ctx);

  ncurses_mode(&ctx, YA); // ncurses mode on

  layout(&ctx); // drawing layout

  pthread_create(&ctx.pk_thread, NULL, sniff_run, &ctx);

  int ch;
  while (!ctx.quit) {
    if (now() - ctx.lastsample >= ctx.delay / 1000.0) netdev_check(&ctx); // if time == delay, exec
    draw_all(&ctx);
    if ((ch = getch()) != ERR) control_handle(&ctx, ch);
  }

  if (ctx.has_worker) pthread_join(ctx.worker, NULL);
  pthread_join(ctx.pk_thread, NULL); // Wait for sniffer to close
  pthread_mutex_destroy(&ctx.pk_lock);

  ncurses_mode(&ctx, NA);
  curl_global_cleanup();
  return 0;
}
