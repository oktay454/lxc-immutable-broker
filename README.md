# lxc-immutable-broker

This is an LXC seccomp notify proxy. It lets software inside an unprivileged container, such as Veeam Hardened Repository, use `chattr +i/+a` (`FS_IOC_SETFLAGS` / `FS_IOC_FSSETXATTR`). Only the configured repository directory is affected, and the container gains no capability.

## How it works

1. The container's seccomp profile sends only the flag-writing `ioctl` calls to the LXC monitor.
2. The monitor forwards the notification to this broker over a SEQPACKET socket, together with `/proc/<pid>`, `/proc/<pid>/mem` and the notify fd.
3. The broker:
   - Hands every request where the immutable/append-only bits **do not change** back to the kernel with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
   - Checks the caller. It must be the container's root (the `lxc.idmap` base), live in the container's own user namespace, and hold `CAP_LINUX_IMMUTABLE`.
   - Gets the target file with `pidfd_getfd`. It reopens the file on the host side with `name_to_handle_at`/`open_by_handle_at` and checks that the host path is under `allow`. The container's mount namespace is never trusted.
   - Changes only the I/A bits. It does not touch other flags, `projid` or `extsize`.
4. In every rejected case the request goes back to the kernel, which returns EPERM. The broker never grants more than a yes in this one defined case.

## Debian package

```bash
apt-get install dh-cargo librust-libc-dev dpkg-dev
```

```bash
dpkg-buildpackage -us -uc -b
```

```bash
apt-get install ../lxc-immutable-broker_0.1.0_amd64.deb
```

## Manual installation (Debian)

```bash
cargo build --release
```

```bash
install -m 0755 target/release/lxc-immutable-broker /usr/sbin/
```

```bash
install -d -m 0755 /etc/lxc-immutable-broker
```

```bash
install -m 0644 dagitim/veeam.seccomp /etc/lxc-immutable-broker/
```

```bash
install -m 0644 dagitim/lxc-immutable-broker.service /etc/systemd/system/
```

```bash
systemctl daemon-reload
```

```bash
systemctl enable --now lxc-immutable-broker.service
```

Per container:
- Fill in and place `/etc/lxc-immutable-broker/<cookie>.conf` (see `dagitim/ornek-ct101.conf`).
- Add the lines from `dagitim/lxc-config-parcasi.conf` to the container's configuration.
- Restart the container.

## Testing

Run `sinama/uctan-uca.sh` (inside an unprivileged container, with the `fake_monitor` example). An actual `+i` only succeeds on the host.

To test on the host:

```bash
lxc-attach -n ct101 -- chattr +i /mnt/repo/deneme
```

```bash
lsattr /srv/veeam/ct101/deneme
```

```bash
journalctl -u lxc-immutable-broker
```
