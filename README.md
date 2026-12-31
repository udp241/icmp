# icmp

Ping tool for the Windows and Linux console. Works like the built-in `ping` but with colored output and a few extra options. It uses the Windows ICMP API (`IcmpSendEcho`), so it doesn't need admin. On Linux it uses a ping socket, which most distros allow without root.

## Usage

```
icmp [options] <host>
```

| Option | Description | Default |
|---|---|---|
| `-t` | Keep pinging until Ctrl+C | off |
| `-n <count>` | Number of echo requests to send | `4` |
| `-l <size>` | Send buffer size in bytes, max 65500 | `32` |
| `-w <ms>` | Timeout per reply | `1000` |
| `-i <ttl>` | Time to live | `128` |
| `-h` | Show help | |

```
icmp google.com
icmp -n 10 1.1.1.1
icmp -t -w 500 192.168.1.1
```

Round trip times show green under 50 ms, yellow under 150 ms, red above that. Stats are printed at the end or when you hit Ctrl+C.

## Build

`make` on Linux, `mingw32-make` on Windows. Or by hand:

Linux:
```
gcc icmp.c -o icmp -O2 -s
```

MinGW:
```
gcc icmp.c -o icmp.exe -O2 -s -static -liphlpapi -lws2_32
```

Visual Studio (x64 Native Tools Command Prompt):
```
cl /O2 icmp.c /Fe:icmp.exe
```

Some Linux distros don't let normal users ping. If you get `Operation not permitted`, run it with `sudo` or allow it once with `sudo setcap cap_net_raw+ep icmp`.

Discord: https://discord.gg/icmp
Telegram: https://t.me/ncahq
