# Loom'a katkıda bulunma

PR açmadan önce aşağıdaki mimari kurallara ve yerel test adımlarına göz atın.

## Mimari kurallar

Bu kurallar projenin temel sınırlarıdır ve PR'larda esnetilmez:

1. Çekirdek sürücüsü ve yönetici (UAC) yetkisi eklenemez. WinDivert, WFP sürücüsü, TUN/TAP, Windows hizmeti veya UAC yükseltmesi kullanılmaz.
2. Harici Go bağımlılığı eklenemez. `go.mod` yalnızca Go standart kütüphanesini kullanır.
3. Sistem proxy (Registry/WinINET) ve sistem DNS ayarları değiştirilemez.
4. `ReadProcessMemory` ve `PROCESS_VM_READ` kullanılamaz; oyun süreçlerine veya genel sistem trafiğine müdahale edilemez.
5. İlk TLS `ClientHello` parçalamasından sonra bağlantı saf `io.Copy` ve TCP Keep-Alive tüneline geçer; uzun ömürlü WebSocket bağlantılarını koparacak kısa idle timeout eklenemez.

## Yerel geliştirme ve test

Gereksinimler: Windows 10/11 (x64) ve Go 1.27+.

```powershell
# Kaynak ve ikon dosyalarını üret
go run ./tools/genicon

# Statik kontrol ve tüm testler
go vet ./...
go test -v -count=1 ./...

# İkili derleme
.\build.ps1
```

## Pull request kontrol listesi

- Değişikliğiniz için ilgili birim testlerini eklediniz mi?
- Türkçe karakterli kullanıcı yollarında (UTF-16 / 8.3 kısa yol) `os.SameFile` uyumu korunuyor mu?
- `go vet ./...` ve `go test -v -count=1 ./...` hata vermeden geçti mi?
- Kişisel yol veya yerel log/config dosyaları (`config.json`, `loom.log`, `dist/`) eklenmedi mi?
