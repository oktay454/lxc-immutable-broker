# lxc-immutable-broker

[English](README.md)

**Ayrıcalıksız LXC kapsayıcıları** içindeki yazılımların değişmezlik (`chattr +i`) ve yalnızca-ekleme (`chattr +a`) dosya özniteliklerini koyup kaldırabilmesini sağlar. Değişiklik yalnızca kapsayıcının kendi bind bağlamalarıyla sınırlıdır ve kapsayıcı hiçbir yetki kazanmaz.

Tipik kullanım, değişmezliğe dayanan yedekleme depolarıdır; Veeam Hardened Repository buna bir örnektir. Aracıda Veeam'e özgü bir şey yoktur.

## Neden

Çekirdek `+i`/`+a` değişikliğine yalnızca **ilk** kullanıcı ad alanında `CAP_LINUX_IMMUTABLE` yetkisiyle izin verir. Ayrıcalıksız kapsayıcının root kullanıcısında bu yetki hiçbir zaman yoktur, bu yüzden `chattr +i` komutu `Operation not permitted` hatasıyla başarısız olur. idmap'li bağlamalar bunu değiştirmez.

## Nasıl çalışır

```
kapsayıcı süreci ── ioctl(FS_IOC_SETFLAGS) ──► seccomp (notify)
                                                    │
                    LXC izleyicisi (host root) ◄────┘
                                                    │ SEQPACKET + fd'ler
                    lxc-immutable-broker (host) ◄───┘
                        denetler, değişikliği ana makinede uygular
```

1. Kapsayıcının seccomp profili yalnızca öznitelik yazan ioctl'leri (`FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR`) LXC izleyicisine yönlendirir. İzleyici bunları aracıya iletir.
2. Aracı kapsayıcıyı LXC izleyici sürecinden tanır (`[lxc monitor] <lxcpath> <ad>`). Kapsayıcının bildirdiği hiçbir bilgiye güvenmez.
3. Değişiklik **yalnızca şu koşulların tümü sağlanırsa** uygulanır:
   - Yalnızca değişmezlik/yalnızca-ekleme bitleri değişiyor olmalı.
   - Çağıran, kapsayıcının (kendi kullanıcı ad alanında) root'u olmalı ve orada `CAP_LINUX_IMMUTABLE` yetkisine sahip olmalı.
   - Dosya **bu kapsayıcının** yazılabilir bind bağlamalarından birinin ve uygun bir dizinin içinde olmalı. Uygun dizin `mount_root` ya da kapsayıcıya özel `allow` olabilir. Dosya ana makinede inode üzerinden yeniden açılır ve gerçek ana makine yolu denetlenir. Bind bağlamaları kapsayıcının LXC yapılandırmasından okunur (`lxc.mount.entry … bind`, `ro` olmadan, `lxc.include` dahil).
4. Diğer tüm istekler olduğu gibi çekirdeğe geri bırakılır ve çekirdek bunları eskisi gibi reddeder. Aracı bu tek durumun ötesinde hiçbir izin vermez.

Yalıtım bağlamalara sadıktır. Bir kapsayıcı yalnızca **kendisine** bağlanmış dizinlerin altındaki dosyalarda işlem yapabilir. Aynı dizin birden fazla kapsayıcıya bağlanmışsa her biri o dizinde işlem yapabilir.

## Kurulum (Debian)

Paketi derleyin:

```bash
apt-get install dh-cargo librust-libc-dev dpkg-dev
```

```bash
dpkg-buildpackage -us -uc -b
```

```bash
apt-get install ../lxc-immutable-broker_0.2.1_amd64.deb
```

Hizmet kendiliğinden etkinleşir ve başlar. Paketin kurduğu dosyalar:

| Yol | Amaç |
|---|---|
| `/usr/sbin/lxc-immutable-broker` | Aracı |
| `/etc/lxc-immutable-broker/broker.conf` | Yapılandırma (conffile) |
| `/usr/share/lxc-immutable-broker/lxc.conf` | LXC include dosyası: seccomp profili ve proxy soketi |
| `/usr/share/lxc-immutable-broker/immutable.seccomp` | LXC'nin varsayılan seccomp kuralları ve notify kuralları |

## Yapılandırma (ana makine başına bir kez)

`/etc/lxc-immutable-broker/broker.conf` dosyasını düzenleyin:

```ini
# Tüm kapsayıcılar için uygun dizin (ana makine yolu). Tekrarlanabilir.
mount_root = /srv/backup

# Tek bir kapsayıcı için ek uygun dizinler (bölüm adı = LXC kapsayıcı adı).
[backup01]
allow = /data/archive
```

Dosya her istekte yeniden okunur, bu yüzden değişiklikler için yeniden başlatma gerekmez. Hiç satır yoksa hiçbir şeye izin verilmez.

## Kapsayıcı ekleme

Kapsayıcının yapılandırmasında depo bağlamasının zaten bulunduğunu varsayalım:

```
lxc.mount.entry = /srv/backup/backup01 mnt/repo none bind,create=dir,idmap=container,nosuid,nodev 0 0
```

1. Kapsayıcı yapılandırmasına, dağıtımın include satırlarından **sonra** şu tek satırı ekleyin (`lxc.seccomp.profile` tek değer alır ve son yazılan geçerlidir):
   ```
   lxc.include = /usr/share/lxc-immutable-broker/lxc.conf
   ```
2. Kapsayıcıyı yeniden başlatın. Seccomp profili başlangıçta yüklendiği için kapsayıcı içinden reboot yetmez:
   ```bash
   lxc-stop -n backup01 && lxc-start -n backup01
   ```

Kapsayıcı başına başka bir şey gerekmez. Aracı bağlamayı kapsayıcı yapılandırmasından okur. `/srv/backup/backup01` dizini `mount_root` altında olduğu için uygundur.

### Doğrulama

```bash
lxc-attach -n backup01 -- sh -c 'touch /mnt/repo/test && chattr +i /mnt/repo/test'
```

```bash
lsattr /srv/backup/backup01/test
```

```bash
journalctl -u lxc-immutable-broker -n 20
```

Günlükte `[backup01] pid=… UYGULANDI flags 0x0 -> 0x10 /srv/backup/backup01/test` benzeri bir satır görünmelidir. Sınama dosyasını silmek için önce `chattr -i` uygulayın.

## Notlar

- Hizmet çalışmıyorsa include satırını içeren kapsayıcılar başlayamaz, çünkü LXC sokete bağlanamaz.
- Bazı uygulamalar veri dizininin dışındaki kendi durum dosyalarını da `+i` yapar, örneğin `/etc` altında. Kapsayıcının kök dosya sistemindeki dosyalara hiçbir zaman izin verilmez; bu yüzden o dizini de bağlayın ve uygun dizinlere ekleyin. Aksi halde uygulama çalışmayı sürdürüp ancak daha sonra, örneğin süresi dolan kilitleri kaldırması gerektiğinde hata verebilir.
- `lxc.mount.fstab` ile tanımlanan bağlamalar dikkate alınmaz.
- Yalnızca x86_64 (amd64) desteklenir.
- `LC_ALL`, `LC_MESSAGES` ya da `LANG` değeri `tr` ile başlıyorsa iletiler Türkçe, değilse İngilizce yazılır.

## Geliştirme

```bash
cargo test
```

Uçtan uca sınama, taklit bir LXC izleyicisiyle (`examples/fake_monitor.rs`) yapılır ve ana makine yetkisi gerektirmez:

```bash
cargo build --release --bins --examples
```

```bash
cargo build --release --bins --examples --features insecure-test --target-dir target-test
```

```bash
tests/e2e.sh
```

> `insecure-test` özelliği, ana makinedeki yeniden açma adımının yerine çağıranın kendi yol görünümünü kullanır. Yalnızca bu sınama için vardır. **Üretim derlemelerinde asla kullanmayın.**

## Destekleyenler

<a href="https://eclit.com">
	<picture>
		<source media="(prefers-color-scheme: dark)" srcset="docs/images/eclit-dark.svg">
		<img src="docs/images/eclit-light.svg" alt="Eclit" width="200">
	</picture>
</a>

## Lisans

GPL-2.0-or-later

Eclit logosu sahibine aittir ve bu lisansın kapsamında değildir.
