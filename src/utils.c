#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <ncurses.h>
#include <locale.h>

#include "DATA.h"
#include "utils.h"

void
  init_first(ctx_24 *ctx)
{
  ctx->delay = 500;
  ctx->stage = ST1_IDLE;
  ctx->limit_i = 2;

  pthread_mutex_init(&ctx->pk_lock, NULL); // Initialize the packet lock

  curl_global_init(CURL_GLOBAL_DEFAULT); // init curl
}

// fn for select mode for ncurses
void
  ncurses_mode(ctx_24 *ctx, int ON)
{
  if(ON){
    /* Force UTF-8 ONLY for this process*/
    setenv("LC_ALL",   "C.UTF-8", 1);
    setenv("LC_CTYPE", "C.UTF-8", 1);
    setenv("LANG",     "C.UTF-8", 1);

    setlocale(LC_ALL, "");          // read the env we just set

    initscr();                 // start ncurses
    cbreak();                  // keys arrive immediately, no Enter needed
    keypad(stdscr, TRUE);
    noecho();                  // don't print the keys you press
    curs_set(0);               // hide cursor (replaces your \033[?25l)
    start_color();
    timeout(100);
    init_pair(1, COLOR_GREEN, COLOR_BLACK);   // download colour
    init_pair(2, COLOR_CYAN,  COLOR_BLACK);   // upload colour
    
    // setup colors
    if (has_colors() && COLORS >= 256) {
       init_pair(1, 46,  COLOR_BLACK);   // download  - bright green
       init_pair(2, 51,  COLOR_BLACK);   // upload    - bright cyan
       init_pair(3, 196, COLOR_BLACK);   // red       - errors
       init_pair(4, 214, COLOR_BLACK);   // orange    - highlights
       init_pair(5, 226, COLOR_BLACK);   // yellow    - warnings/ping
       init_pair(6, 244, COLOR_BLACK);   // gray      - dim/dotted lines
       init_pair(7, 231, COLOR_BLACK);   // white     - normal text
   } else {
       // 8-color fallback
       init_pair(1, COLOR_GREEN,  COLOR_BLACK);
       init_pair(2, COLOR_CYAN,   COLOR_BLACK);
       init_pair(3, COLOR_YELLOW, COLOR_BLACK);
       init_pair(4, COLOR_RED,    COLOR_BLACK);
       init_pair(5, COLOR_MAGENTA,COLOR_BLACK);
       init_pair(6, COLOR_WHITE,  COLOR_BLACK);
       init_pair(7, COLOR_WHITE,  COLOR_BLACK);
    } 
  }

  else{
    endwin();
  }
}

// fn for build string and return it
char *
  format(const char *fmt, ...)
{
  static _Thread_local char buf[256];
  va_list args;
  va_start(args, fmt);
  vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  return buf;
}
