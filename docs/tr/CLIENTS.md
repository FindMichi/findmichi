# Masaüstü istemciler (Windows, macOS)

Durum: önizleme. Paketler **imzasızdır**; Windows SmartScreen ve macOS
Gatekeeper uyarı verir. Önce SHA-256 özetini mutlaka kontrol edin.

## İndirme ve doğrulama

Paketler CI içinde (`.github/workflows/clients.yml`) üretilir ve `client-v*`
etiketlerinde `SHA256SUMS.txt` ile birlikte GitHub sürümü olarak yayınlanır:
`findmichi-windows-amd64.zip`, `findmichi-windows-arm64.zip`,
`findmichi-macos-universal.pkg`.

```powershell
Get-FileHash .\findmichi-windows-amd64.zip -Algorithm SHA256   # SHA256SUMS.txt ile karşılaştırın
```

```sh
shasum -a 256 findmichi-macos-universal.pkg
```

İstemci yalnızca eşleştirdiğiniz sunucuyla konuşur: telemetri, güncelleme
denetimi veya gömülü sunucu yoktur.

## Windows

1. Zip'i bir klasöre açın. Özet doğruysa zip → Özellikler → **Engellemeyi kaldır**.
2. Panelde bir eşleştirme kodu oluşturun (Native devices → New pairing code).
3. PowerShell'i **yönetici olarak** açın (UAC onayı çıkar) ve klasörde:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\install.ps1 -Server https://vpn.ornek.org -Code XXXXX-XXXXX-XXXXX-XXXXX
   ```
   SmartScreen "Windows bilgisayarınızı korudu" derse, yalnızca özet doğruysa
   **Ek bilgi → Yine de çalıştır** seçin.
4. Tepsi simgesi: Bağlan/Kes, İnternet çıkışı, Kill switch, FindMichi penceresi.

* `FindMichi` Windows hizmeti (LocalSystem) Wintun bağdaştırıcısını, rotaları,
  DNS'i ve güvenlik duvarı filtrelerini yönetir; çökerse yeniden başlatılır.
* Tepsi uygulaması sizin hesabınızla çalışır ve hizmetle yalnızca
  `\\.\pipe\findmichi` üzerinden sabit komutlarla konuşur.
* Ayarlar ve cihaz anahtarı: `%ProgramData%\FindMichi` (yalnızca SYSTEM ve Yöneticiler).

Kill switch WFP filtreleriyle çalışır; tünel dışı her şey (sunucu, loopback,
DHCP hariç) engellenir. **Kill switch açıkken yerel ağ (LAN) da engellenir.**
Hizmet çökerse filtreler kalkar, hizmet birkaç saniye içinde yeniden başlar.

Kaldırma (yönetici PowerShell): `.\uninstall.ps1` veya `.\uninstall.ps1 -Purge`,
ardından cihazı panelde iptal edin. Onarım: `findmichi.exe cleanup --all`.

## macOS

1. `.pkg` dosyasını açın. Gatekeeper "tanımlanmamış geliştirici" derse:
   Control-tık → **Aç**, ya da Sistem Ayarları → Gizlilik ve Güvenlik →
   **Yine de Aç** (yalnızca özet doğruysa).
2. Terminal:
   ```sh
   sudo findmichi pair https://vpn.ornek.org XXXXX-XXXXX-XXXXX-XXXXX
   sudo findmichi service install
   open /Applications/FindMichi.app
   ```

* launchd servisi `com.findmichi.client` (root) `utun`, rota, DNS ve pf
  bağlantısını (`com.apple/250.FindMichi`) yönetir.
* Menü çubuğu uygulaması `/var/run/findmichi/findmichi.sock` (root:admin, 0660)
  kullanır; yalnızca yönetici hesaplar tüneli kontrol edebilir.
* pf kuralları servis çökse de **yerinde kalır** (güvenli kapanma);
  `sudo findmichi cleanup --all` ile kaldırılır.

Kaldırma: `sudo findmichi service uninstall && sudo findmichi cleanup --all`,
sonra `/usr/local/bin/findmichi`, `/Applications/FindMichi.app` ve
`/Library/Application Support/FindMichi` silinir, cihaz panelde iptal edilir.
