microsocks on a UniFi gateway
=============================

Runs microsocks on the gateway as a sandboxed systemd service, and starts it again
at every boot with [udm-boot](https://github.com/unifi-utilities/unifi-common).

**This is not supported by Ubiquiti.** You need:

- a gateway with a 64-bit ARM processor (`uname -m` prints `aarch64`) and UniFi OS 4 or
  newer, which udm-boot requires
- SSH access as root
- a network whose devices you trust: there is no password by default, so anything that
  can reach the proxy's address and port can use it

The examples use `192.168.1.1` for the gateway. Replace it with your gateway's address
on the network that should use the proxy.

Install
-------

**1. Get the binary.** Sign in to GitHub, open **Actions → Build**, choose the latest
successful run on `main`, and download the `microsocks-router-aarch64-musl` artifact. It
contains the binary, `10-microsocks.sh` and `SHA256SUMS`. Artifacts expire after 30 days;
use **Run workflow** to make a new one, or build it yourself with Zig 0.13.0 and
`make aarch64`.

Unpack it on your computer and check it:

    unzip microsocks-router-aarch64-musl.zip -d microsocks-unifi
    cd microsocks-unifi
    sha256sum --check SHA256SUMS      # macOS: shasum -a 256 -c SHA256SUMS

**2. Install udm-boot** on the gateway, if `systemctl status udm-boot` doesn't find it.
Follow [its instructions](https://github.com/unifi-utilities/unifi-common#install).

**3. Copy the files.** From your computer:

    ssh root@192.168.1.1 mkdir -p /data/microsocks /data/on_boot.d
    scp microsocks-aarch64-musl root@192.168.1.1:/data/microsocks/microsocks
    scp 10-microsocks.sh root@192.168.1.1:/data/on_boot.d/

**4. Choose the settings and start it.** On the gateway:

    echo 'LAN_IP=192.168.1.1' > /data/microsocks/settings
    chmod 755 /data/on_boot.d/10-microsocks.sh
    /data/on_boot.d/10-microsocks.sh

**5. Check it.** On the gateway, this should say `active (running)`:

    systemctl status microsocks

From a computer on that network, this should print your public IP address:

    curl --socks5-hostname 192.168.1.1:1080 https://ifconfig.me

If the service runs but clients can't connect, a firewall rule may be blocking them.
They need TCP port 1080 and UDP ports 40000-40999 on the gateway.

Settings
--------

Put them in `/data/microsocks/settings`, one `NAME=value` per line, without spaces around
`=`. Only `LAN_IP` is required. Run `/data/on_boot.d/10-microsocks.sh` after every change.

| Setting | Default | Meaning |
| --- | --- | --- |
| `LAN_IP` | none | The gateway address to listen on. Don't use `0.0.0.0`: it includes the internet side |
| `PORT` | `1080` | TCP port |
| `UDP_PORTS` | `40000-40999` | UDP ports that clients send to |
| `PROTECT` | `-L` | `-L` keeps clients away from the gateway's own services. `-N` also keeps them out of the LAN and other VLANs |
| `DNS` | `LAN_IP` | Resolver for DNS that goes through the proxy |
| `IDLE_TIMEOUT` | `3600` | Seconds until an idle connection is closed |
| `LOG_TO` | `journal` | `journal`, or `file` for `/data/microsocks/logs`, rotated daily and kept for a week |
| `EXTRA` | none | More microsocks options, in quotes: `EXTRA='-c 256'` |
| `RUN_AS` | `proxy` | An existing unprivileged user |

Use `PROTECT=-N` if firewall rules keep some of your networks apart. The gateway can reach
all of them, so with `-L` the proxy would let clients get around those rules.

Logs
----

    journalctl -u microsocks -f                  # LOG_TO=journal
    tail -f /data/microsocks/logs/microsocks.log # LOG_TO=file

Update
------

Copy the new binary, and the new script if it changed, over the old ones as in step 3.
Then, on the gateway:

    /data/on_boot.d/10-microsocks.sh

This drops open connections. `systemctl restart microsocks` is not enough: it starts the
old copy again. A firmware update can remove udm-boot; if `systemctl status udm-boot`
doesn't find it afterwards, install it again. The files in `/data` normally stay.

Uninstall
---------

On the gateway:

    /data/on_boot.d/10-microsocks.sh uninstall
    rm /data/on_boot.d/10-microsocks.sh
    rm -r /data/microsocks

The first command stops the service and removes the copies and settings the script made
outside `/data`. The last one also deletes your settings and log files.

To remove udm-boot as well, first check that nothing else in `/data/on_boot.d` needs it:

    ls /data/on_boot.d
    systemctl disable --now udm-boot
    rm /etc/systemd/system/udm-boot.service
    systemctl daemon-reload

What the script does
--------------------

- copies the binary to `/usr/local/bin/microsocks`, owned by root
- writes `/run/systemd/system/microsocks.service` and starts it. `/run` is emptied at
  every boot, which is why udm-boot has to run the script again
- with `LOG_TO=file`, writes `/etc/logrotate.d/microsocks`

The service runs without root rights or capabilities, can't write to the file system
(systemd writes the log), and is limited to 256 MB of memory. The sandbox does not limit
where the proxy can connect; that is what `-L` and `-N` are for.
