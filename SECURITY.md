# Güvenlik Politikası / Security Policy

## Güvenlik ve Gizlilik İlkeleri (Architecture Guarantees)

Loom tasarımı gereği şu katı güvenlik sınırlarına uyar:

1. **Çekirdek Sürücüsü ve Yönetici Yetkisi Yoktur:** WinDivert, WFP sürücüsü, TUN/TAP adaptörü veya Windows Hizmeti içermez; tüm işlemler standart kullanıcı yetkisiyle çalışır.
2. **Süreç Belleğine Dokunulmaz:** Anti-cheat uyumluluğu ve güvenlik için `ReadProcessMemory` veya `PROCESS_VM_READ` hiçbir zaman kullanılmaz. Süreç izleme yalnızca yetkisiz `CreateToolhelp32Snapshot` ve `QueryFullProcessImageNameW` (`PROCESS_QUERY_LIMITED_INFORMATION`) ile yapılır.
3. **Sistem Ağına Müdahale Yoktur:** Windows sistem proxy ayarları (Registry/WinINET) ve Windows sistem DNS ayarları değiştirilmez.
4. **Yalnızca Discord Alan Adları:** `127.0.0.1` üzerinde çalışan yerel HTTP `CONNECT` proxy, TLS `ClientHello` parçalama işlemini yalnızca Discord alan adları (`discord.com`, `discordapp.com`, `discordapp.net`, `discord.gg`, `discord.media`) için uygular.
5. **Doğrulanmış Güncellemeler:** Otomatik güncelleyici yalnızca `https://api.github.com/repos/Osm4Nx/loom/releases/latest` üzerinden sorgu yapar, indirmeleri ve HTTP yönlendirmelerini yalnızca `https://` ve güvenilir GitHub sunucularıyla (`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) sınırlar, ve indirilen ikiliyi `SHA256SUMS.txt` ile sabit-zamanlı (`crypto/subtle`) doğrulamadan çalıştırmaz/değiştirmez.

## Güvenlik Açığı Bildirimi / Reporting a Vulnerability

Bir güvenlik açığı tespit ederseniz:
- Lütfen hassas istismar ayrıntılarını herkese açık Issue olarak paylaşmayın.
- [GitHub Security Advisories](https://github.com/Osm4Nx/loom/security/advisories/new) üzerinden özel bildirim açabilir veya [@Osm4Nx](https://github.com/Osm4Nx) ile iletişime geçebilirsiniz.
