# OpenPath (`dns.exe`)

Windows 10/11 (x64) için VPN ve çekirdek sürücüsü gerektirmeyen, tamamen açık kaynaklı **Yerel DNS (`:53`) + Şeffaf TLS SNI Relay (`:443`) + Akıllı Tarayıcı Proxy (`:8085`)** aracı.

## Nasıl Çalışır?
- **Şifreli DNS (DoH):** Alan adlarını yerel İSS DNS'i yerine doğrudan `1.1.1.1` (Cloudflare) ve `8.8.8.8` (Google) HTTPS üzerinden çözer.
- **Akıllı Oto-Seçim:** Her alan adı için `DIREKT` ve `OOB` (`SocketFlags.OutOfBand`) yöntemlerini eşzamanlı deneyip en hızlı çalışanı 30 dakika önbelleğe alır (CDN'ler direkt tam hızda, filtrelenen alanlar OOB ile açılır).
- **Oyun & Masaüstü Uygulamaları (Roblox, Discord vb.):** Proxy ayarını okumayan uygulamalar için `127.0.0.1:53` yerel DNS ve `127.0.0.1:443` şeffaf SNI relay kullanır; sahte sertifika veya MITM yapmaz.
- **Tamamen Yerel:** Hiçbir sunucuya veri/telemetri göndermez, yalnızca `127.0.0.1` / `::1` üzerinde dinler.

## Kullanım
1. `dns.exe` dosyasına çift tıklayın ve Windows Yönetici (UAC) onayını verin.
2. Pencere açılmaz; uygulama arka planda çalışır (Görev Yöneticisi'nde `dns.exe` olarak görünür).
3. Kapatmak için sağ alttaki sistem tepsisinde bulunan **yeşil simgeye sağ tıklayıp `Durdur ve Çık`** deyin — Windows DNS ve proxy ayarlarınız otomatik eski haline döner.
4. Görev Yöneticisi'nden zorla kapatırsanız ağ ayarlarını sıfırlamak için komut satırında `dns.exe --reset` çalıştırabilirsiniz.
5. İsteğe bağlı: Aynı klasöre satır satır alan adı yazdığınız bir `domains.txt` dosyası ekleyerek ek uygulama/oyun alan adlarını koruma listesine alabilirsiniz.

## Kendiniz Derleyin (Şeffaflık & Güven)
`dns.exe` ticari bir kod imzalama sertifikasıyla imzalanmadığı için bazı antivirüslerin yapay zeka (ML) taramalarında yanlış pozitif verebilir. Hazır `.exe` yerine tüm kaynak kodu (`Program.cs`) inceleyip kendi bilgisayarınızda 1 saniyede derleyebilirsiniz:

1. `Program.cs`, `dns.manifest` ve `build.bat` dosyalarını aynı klasöre alın.
2. `build.bat` dosyasına çift tıklayın — Windows'un dahili `.NET Framework 4` derleyicisi (`csc.exe`) ile sıfırdan `dns.exe` üretilir (ek kurulum gerekmez).

## Lisans
MIT License — bkz. `LICENSE`.
