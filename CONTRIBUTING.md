# Loom'a Katkıda Bulunma Rehberi

Katkılarınız için teşekkürler! Lütfen PR göndermeden önce projenin temel mimari kurallarını ve yerel doğrulama adımlarını inceleyin.

## Temel Proje Kuralları (Değiştirilemez)

1. **Sıfır Çekirdek Sürücüsü / Sıfır Admin (UAC):** WinDivert, WFP sürücüsü, TUN/TAP, Windows Servisi veya UAC yükseltmesi eklenemez.
2. **Sıfır Harici Go Bağımlılığı:** `go.mod` yalnızca Go standart kütüphanesini kullanır. Üçüncü parti paket eklemeyin.
3. **Sistem Ağına Dokunulmaz:** Sistem proxy (Registry/WinINET) ve sistem DNS ayarları değiştirilemez.
4. **Anti-Cheat ve Oyun İzolasyonu:** `ReadProcessMemory` / `PROCESS_VM_READ` kullanılamaz; oyun süreçlerine veya genel trafiğe müdahale edilemez.
5. **Discord Kararlılığı:** İlk TLS `ClientHello` parçalama sonrası saf `io.Copy` + TCP Keep-Alive tüneline geçilir; uzun ömürlü WebSocket bağlantılarını koparacak kısa idle timeout konulamaz.

## Yerel Geliştirme ve Test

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

## Pull Request Kontrol Listesi

- Kod değişikliğiniz ilgili birim testleriyle kapsandı mı?
- Türkçe Unicode kullanıcı yolu (`CİHAN` vb.) senaryolarında `os.SameFile` / UTF-16 uyumu korundu mu?
- `go vet ./...` ve `go test -v -count=1 ./...` tamamen yeşil geçti mi?
- Kişisel yol veya yerel log/config dosyası (`config.json`, `loom.log`, `dist/`) eklenmediğinden emin oldunuz mu?
