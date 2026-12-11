# FindMichi VPN (Türkçe)

[English](../../README.md)

FindMichi, tamamen açık kaynak ve **kendi sunucunda barındırdığın** bir VPN'dir. Sunucuyu
kendi makinende (VPS, ev sunucusu veya PC) çalıştırırsın; hiçbir kurulum merkezi bir
hizmete bağlanmaz.

- **Sunucu + yönetim paneli:** tek konteyner, SQLite, TOTP iki adımlı giriş, kademeli ban merdiveni.
- **Tarayıcı eklentisi (Chrome MV3):** tarayıcı trafiğini sunucunun kimlik doğrulamalı HTTPS proxy'si üzerinden geçirir.
- **Yerel istemciler (Windows, macOS, Linux):** sanal IP, cihazlar arası erişim ve internet çıkışı. *Planlandı.*

## İlkeler

- **Yalnızca self-host:** varsayılan sunucu, telemetri, lisans veya güncelleme kontrolü yok.
- **Yalnızca kanıtlanmış kriptografi**, şifreleme dahil her şey açık.
- **Varsayılan olarak güvenli:** OWASP Top 10 / ASVS 5.0.

## Topluluk taahhüdü

FindMichi'nin çekirdeği her zaman açık kaynak kalacak. Açık sürümden hiçbir özellik geri
çekilmeyecek. Olası ticari teklifler (barındırma, destek, ticari lisans) yalnızca ektir.

## Lisans

Sunucu AGPL-3.0, istemci, eklenti ve ortak protokol Apache-2.0. Katkılar için [CLA](../../CLA.md) gerekir.
Kurulum: [docs/INSTALL.md](../INSTALL.md). İnternet çıkışı: [EXIT.md](EXIT.md).
