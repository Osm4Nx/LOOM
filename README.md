<div align="center">

<img src="assets/icon.png" width="128" alt="Loom Logo">

# Loom

Windows için kullanıcı alanında çalışan, sürücüsüz ve anti-cheat uyumlu Discord DPI atlatma başlatıcısı.

[![GitHub Release](https://img.shields.io/github/v/release/Osm4Nx/loom?style=flat-square&color=5865F2)](https://github.com/Osm4Nx/loom/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27%2B%20(Zero%20Deps)-00ADD8?style=flat-square&logo=go)](go.mod)
[![Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)](https://github.com/Osm4Nx/loom/releases/latest)
[![CI](https://github.com/Osm4Nx/loom/actions/workflows/ci.yml/badge.svg)](https://github.com/Osm4Nx/loom/actions/workflows/ci.yml)

</div>

> **English:** Loom is a user-space Discord launcher for Windows that runs without kernel drivers or administrator privileges. It bypasses ISP TLS/SNI Deep Packet Inspection (DPI) with an isolated loopback HTTP `CONNECT` proxy, a staggered racing DoH resolver, and TLS ClientHello record splitting. Unlike kernel-driver tools such as WinDivert or GoodbyeDPI, it leaves Windows system proxy/DNS settings and game processes untouched, so it works safely alongside Vanguard, FACEIT, and EAC anti-cheat systems. After Discord closes, Loom exits on its own a few seconds later.

## Neden Loom?

Çoğu DPI atlatma aracı sisteme `WinDivert` çekirdek sürücüsü kurar, yönetici (UAC) yetkisi ister veya tüm bilgisayarın ağ ve DNS ayarlarını değiştirir. Bu yöntem Valorant (Vanguard), CS2 (FACEIT) ve Easy Anti-Cheat (EAC) gibi çekirdek seviyesi anti-cheat kullanan oyunlarda çakışmalara veya güvenlik uyarılarına yol açabilir.

Loom bunun yerine yalnızca kullanıcı alanında çalışır:

- WinDivert, WFP sürücüsü, TUN/TAP adaptörü veya Windows hizmeti kurmaz; yönetici (UAC) yetkisi istemez.
- Discord'u kendi yerel `--proxy-server=http://127.0.0.1:<PORT>` parametresiyle başlatır; oyun süreçlerine ve Windows'un genel ağ trafiğine dokunmaz.
- Windows Registry / WinINET sistem proxy ayarlarını ve sistem DNS ayarlarını değiştirmez. DNS çözümlemesini kendi içindeki paralel yarışan DoH sunucularıyla (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `94.140.14.14`) yapar.
- İlk TLS `ClientHello` kaydını yalnızca Discord alan adlarında (`discord.com`, `discordapp.com`, `discordapp.net`, `discord.gg`, `discord.media`) böler ve Post-Quantum (~1600-2000+ bayt) tam kayıt okumasını destekler. Ardından `gateway.discord.gg` WebSocket bağlantıları dahil saf `io.Copy` ve TCP Keep-Alive tüneline geçer.
- Discord güncellendiğinde (`Update.exe`, `updater_bootstrap.exe` veya `app-1.0.xxxx` / `phoenix-2.0.xxxx` değişimi) yeni sürümü tekrar proxy ile açar. Discord kapatıldıktan yaklaşık 6 saniye sonra kendini sonlandırır ve arka planda çalışmaya devam etmez.
- **Discord Phoenix (Rust) desteği:** `%LOCALAPPDATA%\Discord\launcher_settings.toml` içinde `distribution = "phoenix"` seçiliyse en güncel `phoenix-*` istemcisini yalnızca `--proxy-server` parametresiyle (Rust Gateway uyumluluğu için `HTTP_PROXY`/`HTTPS_PROXY` ortam değişkenleri olmadan) başlatır; dosya yoksa veya `"app"` ise klasik Electron istemcisi kullanılır. İstemci içinde klasik ve Phoenix arasında canlı geçiş yapıldığında yeni istemciyi proxy'yi kapatmadan devralır; otomatik modda Phoenix ilk 8 saniyede pencere açmadan hatayla kapanırsa klasik Electron'a geri düşer. İsteğe bağlı `--phoenix` ve `--classic` bayraklarıyla seçim zorlanabilir.
- Yalnızca Go standart kütüphanesiyle derlenir; harici Go bağımlılığı yoktur.

## Loom ve GoodbyeDPI karşılaştırması

| Özellik | Loom | GoodbyeDPI / WinDivert araçları |
| :--- | :--- | :--- |
| Çalışma alanı | Kullanıcı alanı (user-space) | Çekirdek sürücüsü (`WinDivert.sys`) |
| Yönetici (UAC) yetkisi | Gerekmez | Gerekir (hizmet / sürücü yüklemesi) |
| Anti-cheat (Vanguard, FACEIT, EAC) | Uyumlu (oyun trafiğine dokunmaz) | Sürücü çakışması / engelleme riski |
| Etki kapsamı | Yalnızca Discord süreçleri | Tüm sistem ağı (veya filtreli sürücü kancası) |
| Sistem proxy / DNS değişikliği | Yok | Sürücü seviyesinde DNS/paket müdahalesi |
| Arka plan çalışması | Discord kapanınca otomatik kapanır | Arka planda sürekli çalışan servis/sürücü |
| Discord güncellemesi | Otomatik algılar ve proxy ile açar | Manuel müdahale gerekmez ancak sürekli servis açık kalır |

## Kurulum

1. [GitHub Releases](https://github.com/Osm4Nx/loom/releases/latest) sayfasından son sürümdeki `Loom-v1.2.0.zip` (veya doğrudan `loom.exe`) dosyasını indirin.
2. `.zip` indirdiyseniz içeriği bir klasöre çıkarın (arşiv içinden doğrudan çalıştırmayın) ve `loom.exe` dosyasına çift tıklayın.
3. İlk açılışta Loom kurulum yapmak isteyip istemediğinizi sorar:
   - **Evet:** `%LOCALAPPDATA%\Loom` klasörüne kurulur, Masaüstü ve Başlat Menüsü'ne `Loom` kısayolu eklenir, Ayarlar'a kaldırma kaydı yazılır ve Discord başlatılır.
   - **Hayır:** Kurulum yapmadan o oturumluk taşınabilir modda çalışır.

### Windows güvenlik uyarıları

- SmartScreen ("Windows bilgisayarınızı korudu") uyarısı, ikili dosyada ticari dijital imza sertifikası bulunmadığı için çıkar. Devam etmek için **Ek bilgi → Yine de çalıştır** seçeneğini kullanın.
- Windows 11 Akıllı Uygulama Denetimi (Smart App Control) engeliyle karşılaşırsanız `Başlat → Windows Güvenliği → Uygulama ve tarayıcı denetimi → Akıllı Uygulama Denetimi ayarları` üzerinden ayarı **Kapalı** yapıp bilgisayarı yeniden başlatmanız gerekir. Windows Defender antivirüsü çalışmaya devam eder.

## Otomatik güncelleme

Discord açıldıktan sonra Loom, açılışı geciktirmeden arka planda en fazla 12 saatte bir GitHub Releases üzerinden yeni sürüm kontrolü yapar. Yeni bir sürüm varsa onay ister (`Evet: Güncelle`, `Hayır: Bu sürümü atla`, `İptal: Daha sonra hatırlat`).

Onay verdiğinizde yalnızca `github.com` ve `githubusercontent.com` HTTPS adreslerinden `SHA256SUMS.txt` ile `loom.exe` indirilir. İndirilen dosyanın SHA256 özeti doğrulanır, çalışan ikili Windows'ta atomik yeniden adlandırma (`loom.exe.old`) yoluyla değiştirilir ve açık Discord oturumu kesilmez. Otomatik kontrolü kapatmak için `%APPDATA%\Loom\config.json` dosyasında `"auto_update": false` ayarını yapabilir veya `--no-update` bayrağıyla başlatabilirsiniz.

## Kaldırma

Sistemde sürücü veya hizmet bırakmadığı için Loom'u şu yollardan biriyle kaldırabilirsiniz:

- Başlat Menüsü → Loom → Loom Kaldır
- Windows Ayarlar → Uygulamalar → Yüklü Uygulamalar → Loom → Kaldır
- Komut satırından `loom.exe --uninstall`

## İSS ve ağ notları

- Türk Telekom, TurkNet ve Kablonet hatlarında ilk açılıştaki strateji taraması çalışan stratejiyi (`tlsrec_sni_mid` vb.) seçip `%APPDATA%\Loom\config.json` içine kaydeder.
- Vodafone Türkiye'de Cloudflare (`1.1.1.1`) engelli veya yavaş olabildiği için paralel DoH yarışı otomatik olarak `8.8.8.8`, `9.9.9.9` veya AdGuard sunucularına geçer. Sesli sohbette "RTC bağlanıyor" sorunu yaşarsanız Windows IPv4 DNS adresinizi Google DNS (`8.8.8.8` / `8.8.4.4`) yapmanız önerilir.
- Superonline gibi sert DPI uygulayan hatlarda Loom 10 farklı kullanıcı alanı stratejisi dener; hiçbiri geçmezse hata penceresi gösterir.

## Sorun giderme

Hata penceresinde "Evet" seçeneğine tıklarsanız `%APPDATA%\Loom\loom.log` dosyası Windows Gezgini'nde seçili olarak açılır; bu logu [GitHub Issues](https://github.com/Osm4Nx/loom/issues) üzerinden paylaşabilirsiniz.

Konsoldan ağ tanılama çalıştırmak için CLI derlemesini kullanabilirsiniz:

```powershell
.\dist\loom-cli.exe --check
```

## Kaynak koddan derleme

Gereksinimler: Windows 10/11 (x64) ve Go 1.27+. Harici Go modülü indirilmez.

```powershell
git clone https://github.com/Osm4Nx/loom.git
cd loom
go test -v -count=1 ./...
.\build.ps1
```

Doğrudan Go CLI ile derlemek için:

```powershell
go run ./tools/genicon -version 1.2.0
go build -trimpath -ldflags="-H=windowsgui" -o dist\loom.exe ./cmd/loom
go build -trimpath -o dist\loom-cli.exe ./cmd/loom
```

## Komut satırı bayrakları

| Bayrak | Açıklama |
| :--- | :--- |
| `--check` | Discord'u açmadan DoH, çalışan DPI stratejisini ve Discord uç noktalarını (`updates.discord.com` TLS 1.2 dahil) test eder. |
| `--phoenix` | `launcher_settings.toml` ayarından bağımsız olarak Discord Phoenix (`phoenix-*`) istemcisini başlatır. |
| `--classic` | `launcher_settings.toml` ayarından bağımsız olarak klasik Electron (`app-*`) istemcisini başlatır. |
| `--check-update` | GitHub Releases üzerinden yeni sürüm olup olmadığını kontrol eder. |
| `--update` | Yeni sürüm varsa indirir, SHA256 özetini doğrular ve ikiliyi günceller. |
| `--no-update` | Bu oturumda arka plan güncelleme kontrolünü devre dışı bırakır. |
| `--install` | Loom'u `%LOCALAPPDATA%\Loom` klasörüne kurar ve kısayolları oluşturur. |
| `--uninstall` | Kısayolları, ayarları ve kurulum dosyalarını kaldırır (`--yes` ile onaysız). |
| `--portable` | İlk açılışta kurulum sormadan taşınabilir modda çalışır. |
| `--no-restart` | Arka planda zaten çalışan Discord süreçlerini kapatmaz. |
| `--debug` | `%APPDATA%\Loom\loom.log` dosyasına ayrıntılı tanılama logu yazar. |

## Lisans

[MIT License](LICENSE) © 2026 Osman Arda Uysal ([@Osm4Nx](https://github.com/Osm4Nx))
