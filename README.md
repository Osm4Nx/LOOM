<div align="center">

<img src="assets/icon.png" width="128" alt="Loom Logo">

# Loom

**Windows için %100 kullanıcı alanında (user-space) çalışan, sürücüsüz, anti-cheat dostu Discord DPI atlatma başlatıcısı.**

[![GitHub Release](https://img.shields.io/github/v/release/Osm4Nx/loom?style=flat-square&color=5865F2)](https://github.com/Osm4Nx/loom/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27%2B%20(Zero%20Deps)-00ADD8?style=flat-square&logo=go)](go.mod)
[![Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)](https://github.com/Osm4Nx/loom/releases/latest)
[![CI](https://github.com/Osm4Nx/loom/actions/workflows/ci.yml/badge.svg)](https://github.com/Osm4Nx/loom/actions/workflows/ci.yml)

</div>

> **English Summary:** **Loom** is a zero-driver, zero-admin-privilege, user-space Discord launcher for Windows that bypasses ISP TLS/SNI Deep Packet Inspection (DPI) using an isolated loopback HTTP `CONNECT` proxy, a staggered racing DoH resolver, and TLS ClientHello record splitting. Unlike kernel-driver tools (WinDivert / GoodbyeDPI), Loom never installs kernel drivers, never modifies Windows system proxy/DNS settings, and never touches game processes—making it safe alongside Vanguard, FACEIT, and EAC anti-cheat systems. It automatically stops itself seconds after Discord exits.

---

## Neden Loom?

Birçok DPI atlatma aracı sistem geneline `WinDivert` çekirdek sürücüsü kurar, yönetici (UAC) yetkisi ister veya tüm bilgisayarın ağ/DNS ayarlarını değiştirir. Bu yaklaşım özellikle **Valorant (Vanguard)**, **CS2 (FACEIT)** ve **Easy Anti-Cheat (EAC)** gibi çekirdek seviyesi anti-cheat korumasını kullanan oyunlarda çakışmalara veya güvenlik uyarılarına yol açabilir.

**Loom bunların hiçbirini yapmaz:**
- **Sıfır Çekirdek Sürücüsü & Sıfır Admin (UAC):** WinDivert, WFP sürücüsü, TUN/TAP adaptörü veya Windows Hizmeti kurmaz.
- **Anti-Cheat Dostu & Oyun İzolasyonu:** Yalnızca Discord'u kendi yerel `--proxy-server=http://127.0.0.1:<PORT>` parametresiyle başlatır; oyun süreçlerine ve Windows sistem ağına kesinlikle dokunmaz.
- **Sıfır Sistem Proxy / Sistem DNS Değişikliği:** Windows Registry / WinINET ayarlarını bozmaz; dahili **paralel yarışan DoH** (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `94.140.14.14`) ile sistem DNS'ini bypass eder.
- **Uzun Ömürlü Bağlantı Kararlılığı:** Yalnızca Discord alan adlarında (`discord.com`, `discordapp.com`, `discordapp.net`, `discord.gg`, `discord.media`) ilk TLS `ClientHello` kaydını böler (Post-Quantum ~1600-2000+ bayt tam kayıt okuma destekli); ardından `gateway.discord.gg` WebSocket bağlantıları dahil saf `io.Copy` + TCP Keep-Alive tüneline geçer.
- **Otomatik Kapanma & Güncelleme Toparlama:** Discord güncelleme yaptığında (`Update.exe` veya `app-1.0.xxxx` değişimi) yeni sürümü otomatik olarak proxy ile yeniden başlatır. Kullanıcı Discord'u kapattığında ~6 saniye içinde kendini sıfır RAM ile sonlandırır.
- **Sıfır Harici Go Bağımlılığı:** Yalnızca saf Go standart kütüphanesiyle derlenir.

---

## Loom vs GoodbyeDPI Karşılaştırması

| Özellik | Loom | GoodbyeDPI / WinDivert Araçları |
| :--- | :--- | :--- |
| **Çalışma Alanı** | %100 Kullanıcı Alanı (User-Space) | Çekirdek Sürücüsü (`WinDivert.sys`) |
| **Yönetici (UAC) Yetkisi** | Gerekmez | Gerekir (hizmet / sürücü yüklemesi) |
| **Anti-Cheat (Vanguard, FACEIT, EAC)** | Tam uyumlu (oyun trafiğine dokunmaz) | Sürücü çakışması / engelleme riski |
| **Etki Kapsamı** | Yalnızca Discord süreçleri | Tüm sistem ağı (veya filtreli sürücü kancası) |
| **Sistem Proxy / DNS Değişikliği** | Yok | Sürücü seviyesinde DNS/paket müdahalesi |
| **Arka Plan Tüketimi** | Discord kapanınca otomatik kapanır | Arka planda sürekli çalışan servis/sürücü |
| **Discord Güncelleme Sonrası Toparlama** | Otomatik algılar ve proxy ile açar | Manuel müdahale gerekmez ancak sürekli servis açık kalır |

---

## Tek Tık İndirme ve Kurulum

1. [**Son Sürümü İndirin (GitHub Releases)**](https://github.com/Osm4Nx/loom/releases/latest) sayfasından `Loom-v1.1.0.zip` (veya doğrudan `loom.exe`) dosyasını indirin.
2. `.zip` indirdiyseniz içeriği bir klasöre çıkarın (arşiv içinden doğrudan çalıştırmayın) ve `loom.exe` dosyasına çift tıklayın.
3. İlk açılışta Loom size tek tık kurulum sorusu sorar:
   - **Evet:** `%LOCALAPPDATA%\Loom` klasörüne kurulur, Masaüstü ve Başlat Menüsü'ne `Loom` kısayolu eklenir, Ayarlar'a kaldırma kaydı eklenir ve Discord başlatılır.
   - **Hayır:** Kurulum yapmadan o seferlik taşınabilir modda çalışır.

### Windows Güvenlik Uyarıları Hakkında
- **SmartScreen ("Windows bilgisayarınızı korudu"):** Açık kaynaklı projede ticari dijital imza sertifikası bulunmadığı için çıkar. **Ek bilgi → Yine de çalıştır** seçin.
- **Windows 11 Akıllı Uygulama Denetimi (Smart App Control) engeli:** `Başlat → Windows Güvenliği → Uygulama ve tarayıcı denetimi → Akıllı Uygulama Denetimi ayarları` üzerinden **Kapalı** konuma getirip bilgisayarı yeniden başlatmanız gerekir *(Windows Defender antivirüsü çalışmaya devam eder).*

---

## SHA256 Doğrulamalı Otomatik Güncelleme

- Discord açıldıktan sonra Loom arka planda (açılış hızını **0 ms** etkileyerek) en fazla **12 saatte bir** GitHub Releases üzerinden yeni sürüm kontrolü yapar.
- Yeni sürüm bulunduğunda kullanıcı onayı ister (`Evet: Güncelle`, `Hayır: Bu sürümü atla`, `İptal: Daha sonra hatırlat`).
- Onaylandığında yalnızca resmi `github.com` / `githubusercontent.com` HTTPS adreslerinden `SHA256SUMS.txt` ve `loom.exe` indirilir, **SHA256 özeti birebir doğrulanır**, çalışan ikili Windows atomik yeniden adlandırma (`loom.exe.old`) ile değiştirilir ve **açık Discord oturumunuz kesilmez**.
- Otomatik güncellemeyi kapatmak isterseniz `%APPDATA%\Loom\config.json` içinde `"auto_update": false` yapabilir veya `--no-update` bayrağıyla başlatabilirsiniz.

---

## Kaldırma (Uninstall)

Sistemde hiçbir sürücü veya hizmet kalmadığı için kaldırma işlemi tek tıkla tamamen temizlenir:
- **Başlat Menüsü → Loom → Loom Kaldır**, veya
- **Windows Ayarlar → Uygulamalar → Yüklü Uygulamalar → Loom → Kaldır**, veya
- Komut satırından: `loom.exe --uninstall`

---

## İSS ve Ağ Notları

- **Türk Telekom / TurkNet / Kablonet:** Varsayılan strateji taraması ilk açılışta çalışan stratejiyi (`tlsrec_sni_mid` vb.) seçip `%APPDATA%\Loom\config.json` içine kaydeder.
- **Vodafone Türkiye:** Cloudflare (`1.1.1.1`) engelli/yavaş olabildiği için Loom içindeki paralel DoH yarışı `8.8.8.8` / `9.9.9.9` / AdGuard sağlayıcılarına otomatik geçer. Sesli sohbet (**RTC bağlanıyor**) sorunu yaşarsanız Windows IPv4 DNS adresinizi Google DNS (`8.8.8.8` / `8.8.4.4`) yapmanız önerilir.
- **Superonline vb. sert DPI hatları:** Loom 10 farklı kullanıcı alanı (user-space) stratejisi dener. Hiçbiri geçmezse hata penceresi gösterir.

---

## Sorun Giderme

- Hata penceresi çıktığında **"Evet"** düğmesine tıklayarak `%APPDATA%\Loom\loom.log` dosyasını doğrudan Windows Gezgini'nde seçili açabilir, [GitHub Issues](https://github.com/Osm4Nx/loom/issues) üzerinden paylaşabilirsiniz.
- Konsoldan ağ tanılama çalıştırmak için CLI derlemesiyle:
  ```powershell
  .\dist\loom-cli.exe --check
  ```

---

## Kaynak Koddan Derleme

Gereksinimler: **Windows 10/11 (x64)** ve **Go 1.27+**. Harici Go modülü indirilmez.

```powershell
git clone https://github.com/Osm4Nx/loom.git
cd loom
go test -v -count=1 ./...
.\build.ps1
```

Doğrudan Go CLI ile derlemek için:

```powershell
go run ./tools/genicon -version 1.1.0
go build -trimpath -ldflags="-s -w -H=windowsgui -X loom/internal/version.Version=1.1.0" -o dist\loom.exe ./cmd/loom
go build -trimpath -ldflags="-s -w -X loom/internal/version.Version=1.1.0" -o dist\loom-cli.exe ./cmd/loom
```

---

## Komut Satırı Bayrakları

| Bayrak | Açıklama |
| :--- | :--- |
| `--check` | Discord'u açmadan DoH + çalışan DPI stratejisini ve 3 Discord ucunu (`api/v10/gateway`, `gateway.discord.gg`, `cdn.discordapp.com`) test eder. |
| `--check-update` | GitHub Releases üzerinden yeni sürüm olup olmadığını kontrol eder. |
| `--update` | Yeni sürüm varsa indirir, SHA256 doğrular ve ikiliyi günceller. |
| `--no-update` | Bu oturumda arka plan güncelleme kontrolünü devre dışı bırakır. |
| `--install` | Loom'u `%LOCALAPPDATA%\Loom` klasörüne kurar ve kısayolları oluşturur. |
| `--uninstall` | Kısayolları, ayarları ve kurulum dosyalarını kaldırır (`--yes` ile onaysız). |
| `--portable` | İlk açılışta kurulum sormadan doğrudan taşınabilir çalışır. |
| `--no-restart` | Arka planda zaten çalışan Discord süreçlerini kapatmaz. |
| `--debug` | `%APPDATA%\Loom\loom.log` dosyasına ayrıntılı tanılama logu yazar. |

---

## Lisans

[MIT License](LICENSE) © 2026 Osman Arda Uysal ([@Osm4Nx](https://github.com/Osm4Nx))
