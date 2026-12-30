# Güvenlik politikası / Security policy

## Güvenlik sınırları

Loom şu güvenlik sınırları içinde çalışır:

1. Çekirdek sürücüsü ve yönetici yetkisi kullanmaz. WinDivert, WFP sürücüsü, TUN/TAP adaptörü veya Windows hizmeti içermez; tüm işlemler standart kullanıcı yetkisiyle çalışır.
2. Süreç belleğine dokunmaz. Anti-cheat uyumluluğu ve güvenlik için `ReadProcessMemory` veya `PROCESS_VM_READ` kullanılmaz. Süreç izleme yalnızca yükseltme gerektirmeyen `CreateToolhelp32Snapshot` ve `QueryFullProcessImageNameW` (`PROCESS_QUERY_LIMITED_INFORMATION`) çağrılarıyla yapılır.
3. Windows sistem proxy ayarlarını (Registry/WinINET) ve sistem DNS ayarlarını değiştirmez.
4. `127.0.0.1` üzerinde çalışan yerel HTTP `CONNECT` proxy, TLS `ClientHello` parçalama işlemini yalnızca Discord alan adlarında (`discord.com`, `discordapp.com`, `discordapp.net`, `discord.gg`, `discord.media`) uygular.
5. Otomatik güncelleyici sürüm bilgisini yalnızca `https://api.github.com/repos/Osm4Nx/loom/releases/latest` adresinden sorgular. İndirmeler ve HTTP yönlendirmeleri `https://` ile yalnızca güvenilir GitHub sunucularıyla (`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) sınırlıdır. İndirilen ikili `SHA256SUMS.txt` ile sabit zamanlı (`crypto/subtle`) doğrulanmadan çalıştırılmaz ve mevcut dosyanın yerine konmaz.

## Güvenlik açığı bildirimi / Reporting a vulnerability

Bir güvenlik açığı bulursanız istismar ayrıntılarını herkese açık Issue olarak paylaşmayın. [GitHub Security Advisories](https://github.com/Osm4Nx/loom/security/advisories/new) üzerinden özel bildirim açabilir veya [@Osm4Nx](https://github.com/Osm4Nx) ile iletişime geçebilirsiniz.
