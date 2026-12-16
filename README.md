<p align="center">
  <img src="tonet-banner.svg" alt="tonet" width="640">
</p>

**tonet** is a small network monitor for your terminal, written in C. It shows live download and upload speed as a graph, details about your network interface, packets as they pass by, open ports, and a built-in speed test.

## Requirements
a C compiler, make, and the libcurl and ncurses development packages

```sh
# Debian / Ubuntu
sudo apt install build-essential libcurl4-openssl-dev libncurses-dev

# Fedora
sudo dnf install gcc make libcurl-devel ncurses-devel

# Arch
sudo pacman -S base-devel curl ncurses

# Void
sudo xbps-install -S base-devel libcurl-devel ncurses-devel
```

## Install

```sh
git clone https://github.com/6z7y/tonet.git && cd tonet
make
sudo make install
```

Then run it:

```sh
tonet
```

To remove it:

```sh
sudo make uninstall
```

## Preview

<p align="center">
  <img src="preview.png" alt="Network graph and interface info" width="800">
</p>

## Keys

| Key | Action |
| --- | --- |
| `h` `l` | Switch interface |
| `H` `L` | Packets page / Ports page |
| `s` | Speed test |
| `a` | Graph scale |
| `-` `+` | Update faster / slower |
| `p` | change \[packets \| ports\] page |
| `q` | Quit |


## How it works

The main loop reads your keys and draws the screen (front end). Small collectors read data from Linux and from Cloudflare (back end). They all share one `ctx` struct: the back end writes into it, and the front end only reads it and draws.

```
        FRONT END                          BACK END
   (main thread, ncurses draw)             (reads data from Linux)

  ┌─────────────────────┐          ┌────────────────────────────┐
  │ read keys           │          │ sampler                    │
  │ draw graph + info   │◄── ctx ──│   /proc/net/dev, /sys/...  │
  │ draw packets/ports  │          │ sniffer thread (raw socket)│
  │ show speed test     │          │ speed test thread (curl)   │
  └─────────────────────┘          │ ports (/proc/net/tcp)      │
                                   └────────────────────────────┘
```
