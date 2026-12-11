# Masaüstü istemciler (Windows, macOS)

Durum: önizleme. Paketler **imzasızdır**; Windows SmartScreen ve macOS
Gatekeeper uyarı verir. Önce SHA-256 özetini mutlaka kontrol edin.

## İndirme ve doğrulama

Yükleyiciler CI içinde (`.github/workflows/clients.yml`) üretilir ve `client-v*`
etiketlerinde `SHA256SUMS.txt` ile birlikte GitHub sürümü olarak yayınlanır:
`FindMichi-<sürüm>-x64.msi`, `FindMichi-<sürüm>-arm64.msi` (derlenir, CI'da çalıştırılmaz),
`FindMichi-<sürüm>.dmg` (içinde kurulum pkg'si) ve ikincil olarak
`FindMichi-<sürüm>-windows-<arch>-portable.zip`.

Yükleyiciler **imzasızdır**: Windows SmartScreen ve macOS Gatekeeper uyarı verir.
Önce SHA-256 özetini kontrol edin:

```powershell
Get-FileHash .\FindMichi-0.5.0-x64.msi -Algorithm SHA256   # SHA256SUMS.txt ile karşılaştırın
```

```sh
shasum -a 256 FindMichi-0.5.0.dmg
```

İstemci yalnızca eşleştirdiğiniz sunucuyla konuşur: telemetri, güncelleme denetimi
veya gömülü sunucu yoktur.

## Windows

1. `.msi` dosyasına çift tıklayın (UAC onayı çıkar). SmartScreen "Windows bilgisayarınızı
   korudu" derse yalnızca özet doğruysa **Ek bilgi → Yine de çalıştır** seçin.
   Sessiz kurulum: `msiexec /i FindMichi-0.5.0-x64.msi /qn`.
2. Kurulum `C:\Program Files\FindMichi` altına kopyalar, `FindMichi` hizmetini kaydeder
   (eşleştirme bekler), Başlat menüsüne **FindMichi** ekler ve tepsi uygulamasını her
   oturum açılışında başlatır.
3. Tepsi simgesi → **Open FindMichi** → "Pair this device": sunucu adresini
   (`https://vpn.ornek.org`) ve panelden aldığınız eşleştirme kodunu girin
   (**Native devices → New pairing code**). Komut satırı: `findmichi.exe pair https://vpn.ornek.org KOD`.
4. Tepsi: Bağlan/Kes, İnternet çıkışı, Kill switch ve pencere.

* Hizmet (LocalSystem) Wintun bağdaştırıcısını, rotaları, DNS'i ve güvenlik duvarı
  filtrelerini yönetir; çökerse yeniden başlatılır.
* Tepsi sizin hesabınızla çalışır; hizmetle yalnızca `\\.\pipe\findmichi` üzerinden sabit
  komutlarla konuşur. Eşleştirme yalnızca cihaz **henüz eşleşmemişken** mümkündür.
* Ayarlar ve cihaz anahtarı: `%ProgramData%\FindMichi` (yalnızca SYSTEM ve Yöneticiler).

Kill switch WFP filtreleriyle çalışır; tünel dışı her şey (sunucu, loopback, DHCP hariç)
engellenir. **Kill switch açıkken yerel ağ (LAN) da engellenir.** Hizmet çökerse filtreler
kalkar, hizmet birkaç saniye içinde yeniden başlar.

**Kaldırma**: Ayarlar → Uygulamalar → FindMichi → Kaldır, ya da
`msiexec /x FindMichi-0.5.0-x64.msi /qn`. Tepsi kapatılır; hizmet, Wintun bağdaştırıcısı,
rotalar, DNS ve güvenlik duvarı filtreleri kaldırılır (`findmichi.exe teardown --purge`,
`cleanup --all` dahil); cihaz anahtarı ve ayarlar silinir. Sonra cihazı panelde iptal edin.

## macOS

1. `.dmg` dosyasını açın, `FindMichi.pkg` dosyasına çift tıklayın. Gatekeeper
   "geliştirici doğrulanamadı" derse: **pkg'ye sağ tık → Aç → Aç**, ya da Sistem Ayarları →
   Gizlilik ve Güvenlik → **Yine de Aç**, ya da Terminal'de
   `xattr -d com.apple.quarantine ~/Downloads/FindMichi-0.5.0.dmg` (yalnızca özet doğruysa).
2. Kurulum `/Applications/FindMichi.app` (menü çubuğu, oturum açılışında başlar),
   `/usr/local/bin/findmichi` ve `com.findmichi.client` launchd servisini ekler.
3. Menü çubuğu simgesi → **Open FindMichi** → sunucu adresi ve eşleştirme kodu.
   Ya da: `sudo findmichi pair https://vpn.ornek.org KOD`.

* Servis (root) `utun`, rota, DNS ve pf bağlantısını (`com.apple/250.FindMichi`) yönetir.
* Menü çubuğu uygulaması `/var/run/findmichi/findmichi.sock` (root:admin, 0660) kullanır.
* pf kuralları servis çökse de **yerinde kalır** (güvenli kapanma); launchd servisi yeniden başlatır.

**Kaldırma**: dmg içindeki `Uninstall FindMichi.command` (ilk seferde sağ tık → Aç) ya da
`sudo /usr/local/share/findmichi/uninstall.sh` (`--keep-data` cihaz anahtarını korur).
Uygulama, servis, rota, DNS, pf kuralları ve cihaz anahtarı kaldırılır. Sonra cihazı panelde iptal edin.
