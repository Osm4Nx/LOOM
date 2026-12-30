# Loom Proje Kuralları ve Kesin Kısıtlamalar

## Proje Tanımı
- **Proje Adı:** **Loom** (`loom.exe`)
- **Amaç:** Windows için yalnızca Discord'a özel, %100 kullanıcı alanında (user-space) çalışan, sürücüsüz DPI atlatma başlatıcısı.

## Kesin Kısıtlamalar
1. **SIFIR SÜRÜCÜ / SIFIR YÖNETİCİ YETKİSİ:** WinDivert, WFP sürücüsü, TUN/TAP adaptörü, Windows Servisi veya UAC (Admin) yetkisi kesinlikle kullanılmayacak.
2. **SİSTEM AĞINA DOKUNMA:** Windows'un genel sistem proxy (Registry/WinINET) veya sistem DNS ayarları asla değiştirilmeyecek.
3. **OYUN İZOLASYONU:** Oyun süreçlerine veya genel sistem trafiğine müdahale edilmeyecek.
4. **DISCORD KARARLILIĞI:** Uzun ömürlü WebSocket (`gateway.discord.gg`) bağlantılarını koparacak kısa idle timeout konmayacak; ilk TLS ClientHello paketinden sonra saf TCP aktarımı yapılacak.
5. **REFERANS TEMİZLİĞİ:** `_references/` klasöründen doğrudan kod kopyalanmayacak, sadece mimari analiz için kullanılacak ve final derlemeden önce tamamen silinecek.
