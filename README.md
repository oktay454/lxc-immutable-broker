# lxc-immutable-broker

[Türkçe](README.tr.md)

Lets software inside **unprivileged LXC containers** set and clear the immutable (`chattr +i`) and append-only (`chattr +a`) file attributes. The change is confined to the container's own bind mounts, and the container gains no capability.

A typical use case is a backup repository that relies on immutability, such as a Veeam Hardened Repository. Nothing in the broker is specific to Veeam.

## Why

The kernel allows changes to `+i`/`+a` only with `CAP_LINUX_IMMUTABLE` in the **initial** user namespace. Root inside an unprivileged container never has that capability, so `chattr +i` fails with `Operation not permitted`. Idmapped mounts do not change this.

## How it works

```
container process ── ioctl(FS_IOC_SETFLAGS) ──► seccomp (notify)
                                                    │
                    LXC monitor (host root) ◄───────┘
                                                    │ SEQPACKET + fds
                    lxc-immutable-broker (host) ◄───┘
                        checks, then applies the change on the host
```

1. The container's seccomp profile forwards only the attribute-writing ioctls (`FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`) to the LXC monitor. The monitor passes them on to the broker.
2. The broker identifies the container through the LXC monitor process (`[lxc monitor] <lxcpath> <name>`). It does not trust anything the container reports.
3. The change is applied **only if all of these hold**:
   - Only the immutable/append-only bits change.
   - The caller is root of the container (its own user namespace) and holds `CAP_LINUX_IMMUTABLE` there.
   - The file is inside one of **this container's** writable bind mounts and inside an eligible directory: `mount_root`, or the container's own `allow`. The file is reopened on the host by inode, and its real host path is checked. The bind mounts come from the container's LXC configuration (`lxc.mount.entry … bind`, without `ro`, following `lxc.include`).
4. Every other request goes back to the kernel unchanged, which denies it as before. The broker never grants more than this one case.

Isolation follows the mounts. A container can only touch files under directories that are bind-mounted into **it**. If one directory is mounted into several containers, each of them may change it.

## Installation (Debian)

Build the package:

```bash
apt-get install dh-cargo librust-libc-dev dpkg-dev
```

```bash
dpkg-buildpackage -us -uc -b
```

```bash
apt-get install ../lxc-immutable-broker_0.2.1_amd64.deb
```

The service is enabled and started automatically. This package installs:

| Path | Purpose |
|---|---|
| `/usr/sbin/lxc-immutable-broker` | The broker |
| `/etc/lxc-immutable-broker/broker.conf` | Configuration (conffile) |
| `/usr/share/lxc-immutable-broker/lxc.conf` | LXC include: seccomp profile and proxy socket |
| `/usr/share/lxc-immutable-broker/immutable.seccomp` | LXC's default seccomp rules plus the notify rules |

## Configuration (once per host)

Edit `/etc/lxc-immutable-broker/broker.conf`:

```ini
# Eligible for all containers (host path). May be repeated.
mount_root = /srv/backup

# Additional eligible directories for one container (section = LXC container name).
[backup01]
allow = /data/archive
```

The file is read for every request, so changes need no restart. With no entries nothing is permitted.

## Adding a container

Suppose the container's configuration already contains the repository mount:

```
lxc.mount.entry = /srv/backup/backup01 mnt/repo none bind,create=dir,idmap=container,nosuid,nodev 0 0
```

1. Add this single line to the container's configuration, **after** the distribution includes (`lxc.seccomp.profile` takes one value and the last one wins):
   ```
   lxc.include = /usr/share/lxc-immutable-broker/lxc.conf
   ```
2. Restart the container. A reboot from inside the container is not enough, because the seccomp profile is loaded at start:
   ```bash
   lxc-stop -n backup01 && lxc-start -n backup01
   ```

Nothing else is needed for each container. The broker reads the mount from the container configuration. `/srv/backup/backup01` is under `mount_root`, so it is eligible.

### Verify

```bash
lxc-attach -n backup01 -- sh -c 'touch /mnt/repo/test && chattr +i /mnt/repo/test'
```

```bash
lsattr /srv/backup/backup01/test
```

```bash
journalctl -u lxc-immutable-broker -n 20
```

The journal should show a line like `[backup01] pid=… APPLIED flags 0x0 -> 0x10 /srv/backup/backup01/test`. To remove the test file, run `chattr -i` first.

## Notes

- While the service is not running, containers with the include line cannot start. LXC fails to connect to the socket.
- Some applications also set `+i` on their own state files outside the data directory, for example under `/etc`. Files on the container's root filesystem are never permitted, so bind-mount that directory as well and make it eligible. Otherwise the application may keep working and fail only later, for example when it has to release expired locks.
- Mounts defined with `lxc.mount.fstab` are not taken into account.
- Only x86_64 (amd64) is supported.
- Messages are printed in Turkish when `LC_ALL`, `LC_MESSAGES` or `LANG` starts with `tr`, otherwise in English.

## Development

```bash
cargo test
```

End-to-end test with an emulated LXC monitor (`examples/fake_monitor.rs`). It runs without host privileges:

```bash
cargo build --release --bins --examples
```

```bash
cargo build --release --bins --examples --features insecure-test --target-dir target-test
```

```bash
tests/e2e.sh
```

> The `insecure-test` feature replaces the host-side reopen with the caller's own path view. It exists only for this test. **Never use it in production builds.**

## Supporters

<a href="https://eclit.com">
	<picture>
		<source media="(prefers-color-scheme: dark)" srcset="docs/images/eclit-dark.svg">
		<img src="docs/images/eclit-light.svg" alt="Eclit" width="200">
	</picture>
</a>

## License

GPL-2.0-or-later

The Eclit logo belongs to its owner and is not covered by this license.
