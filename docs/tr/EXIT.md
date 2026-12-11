# Yerel istemciler için internet çıkışı

Yerel istemci tüm internet trafiğini sunucu üzerinden gönderebilir. İki anahtarın da açık
olması gerekir: paneldeki cihaz başına **çıkış izni** (Native devices → Internet exit, denetim
günlüğüne `device_exit` olarak yazılır; yeni cihazlarda varsayılan `FM_EXIT_DEFAULT`, açık) ve
cihazdaki **`findmichi exit on|off`** (varsayılan açık). Yönetici izin vermediyse istemci
yalnızca sanal ağı tünelden geçirir ve hiçbir şeyi engellemez.

**Sunucu:** Tünel paketleri kullanıcı alanındaki bir TCP/IP yığınında (gVisor netstack)
sonlandırılır; her bağlantı sunucunun kendi soketiyle yeniden açılır. Trafik sunucunun
adresiyle çıkar (NAT); konteynerde ek yetki (NET_ADMIN) veya `/dev/net/tun` gerekmez.
Tarayıcı proxy'siyle aynı kural uygulanır: loopback, link-local (`169.254.169.254` bulut
metadata dahil), multicast, sanal ağ, özel aralıklar (RFC 1918, ULA vb.), sunucunun kendi
arayüz ağları (Docker ağları) ve 25 numaralı port engellidir. `10.88.0.1` DNS sunucusudur:
sorguları sunucunun kendi çözümleyicisine iletir ve engelli aralıklara işaret eden cevapları
siler (DNS rebinding koruması). Hedefler günlüğe yazılmaz.

**İstemci (Linux):** Çıkış açıkken tüm trafik politika yönlendirmesiyle (`fwmark 0x464d`,
tablo `17997`) tünele gider; sunucuya giden tünel bağlantısı tünelin dışında kalır, yerel ağ
erişilebilir kalır. DNS sızıntısı: systemd-resolved varsa `fm0` için `~.` alanı, yoksa
`/etc/resolv.conf` yerinde yeniden yazılır; ayrıca nftables başka arayüzden giden 53
numaralı port trafiğini reddeder. IPv6 sızıntısı: sunucu IPv6 veriyorsa IPv6 tünelden gider,
vermiyorsa engellenir. **Kill switch** varsayılan açıktır (`findmichi killswitch off` ile
kapatılır): tünel düştüğünde `fm0` dışındaki trafik engellenir (yerel ağ ve DHCP hariç).

**Geri alma:** `findmichi down` her şeyi eski haline getirir. Çökmede
`findmichi cleanup` (systemd `ExecStopPost`) yönlendirmeyi ve DNS'i geri alır, kill switch
tünel dönene kadar açık kalır; `sudo findmichi cleanup --all` onu da kaldırır.

Ayrıntılar (İngilizce): [docs/EXIT.md](../EXIT.md).
