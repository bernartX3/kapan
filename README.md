# Kapan

Bilgisayarını gizlice uzaktan yöneten (RAT) ve hesaplarını çalan (Discord token, tarayıcı şifresi, Minecraft) zararlıları yakalayan, sıradan kullanıcılar için yazılmış açık kaynak bir Windows programı.

[English](README.en.md)

![Kapan penceresi, örnek verilerle](docs/durum.png)

Kapan arka planda birkaç saniyede bir çalışan programlara bakar. RAT gibi davranan birini görürse haber verir ve nedenini düz bir dille anlatır. Sen onaylarsan programı durdurur, açılışta başlamasını engeller ve karantinaya alır.

- **Sormadan dokunmaz.** Hiçbir programı kendiliğinden kapatmaz veya silmez.
- **Geri alınabilir.** Durdurduğun her şeyi, başlangıç kayıtlarıyla birlikte tek tıkla geri yükleyebilirsin.
- **İnternete veri göndermez.** Hesap, telemetri veya bulut yoktur.

## Neyi yakalar?

| Davranış | Örnek |
| --- | --- |
| Kendini gizleyen programlar | `fatura.pdf.exe`, `AppData` içindeki sahte `svchost.exe`, `scvhost.exe` |
| Açılışa gizlice yerleşenler | Kayıt defteri, zamanlanmış görev, hizmet, başlangıç klasörü, Winlogon |
| Sürekli dışarıya bağlı kalanlar | Aynı adresten ayrılmayan veya durmadan yeniden deneyen bilinmeyen program |
| Windows araçlarının içine saklananlar | İnternete bağlanan `RegAsm.exe`, Word'ün başlattığı PowerShell |
| Kamera ve mikrofonu kullananlar | O sırada kameranı kullanan, yayıncısı belirsiz program |
| Hesap çalan dosyalar | Discord token'ını webhook'a yollayan mod, kayıtlı tarayıcı şifrelerini okuyan `.exe` |
| Tuzağa düşen hırsızlar | Kapan'ın koyduğu sahte tarayıcı, Discord veya cüzdan dosyasını açan program |
| Hesap dosyalarına bakanlar | Discord'un, Chrome'un veya Firefox'un anahtar dosyasını açan başka bir program |
| Discord'a eklenen kod | Discord'un `index.js` dosyasına yerleşip her açılışta çalışan zararlı |
| Uzaktan erişim programları | AnyDesk, TeamViewer ve benzerleri. Zararlı değildir, ama telefon dolandırıcıları kurdurabilir |

Tek başına masum olabilecek işaretler az puan alır ve ancak birleşince uyarıya dönüşür. Bütün puanlar [`src/rules.rs`](src/rules.rs) dosyasında açıkça yazılıdır.

### Dosyaların içine nasıl bakar?

Jar, zip, exe ve betik dosyalarını **çalıştırmadan** açar. İç içe jar'lara, PyInstaller ile yapılmış exe'lere, ters çevrilerek ya da base64 ile gizlenmiş yazılara da bakar. İndirilenler, Masaüstü, Belgeler, geçici dosyalar ve bilinen Minecraft başlatıcılarının `mods` klasörleri otomatik taranır.

Başka bir dosyayı kontrol etmek için **Dosya kontrol et** düğmesine bas ya da dosyayı pencereye sürükle. Açmadan önce kontrol et.

Kapan, Discord token'ını veya şifrelerini kendisi okumaz; yalnızca bunları okuyan kodu arar.

### Tuzak dosyalar

Bir hırsız içindeki yazıları şifreleyip gizlenebilir, ama hesabını çalmak için o dosyaları **açmak zorundadır**. Kapan, artık kullanılmayan bazı tarayıcı, Discord istemcisi ve cüzdanların `AppData` klasörlerine sahte dosyalar koyar. Çalıcıların listelerinde bu programlar hâlâ yer alır, normal programların ise onlara bakması için pek sebep yoktur. Biri açınca Kapan hangi program olduğunu bulur ve sana bildirir; program o sırada kapanmış olsa bile.

- Hangi tuzakların kurulduğu her açılışta rastgele seçilir.
- O adla bir klasörün zaten varsa Kapan ona dokunmaz.
- Kapan'dan çıkınca ya da **Ayarlar**'dan kapatınca tuzaklar silinir.

### Gerçek hesap dosyalarını izlemek

Discord ve tarayıcılar, kayıtlı token ve şifrelerin anahtarını belirli bir dosyada tutar. Bunları diskten çalmak isteyen bir program o dosyayı açmak zorundadır. Kapan bu dosyalarda nöbet tutar ve uygulamanın kendisi dışında imzasız bir program açarsa haber verir. İzlenenler: Discord, Chrome, Edge, Brave, Vivaldi, Yandex, Opera ve Firefox.

- Kapan bu dosyaların içini okumaz; Windows'tan okuma izni bile istemez. Kimin açtığını bulmak için, o anda dosya açmayı bekleyen programların hangi dosyayı istediğine bakar.
- Tarayıcıdan çerez alan `yt-dlp` gibi araçlar da uyarı verebilir. Kendin kullanıyorsan "Güveniyorum" de.
- İstemezsen **Ayarlar**'dan kapatabilirsin.

## Neyi yapamaz?

- **Antivirüsün yerini tutmaz.** Windows Defender açık kalsın; Kapan onunla birlikte çalışır.
- **Bütün RAT'ları yakalayamaz.** Çekirdeğe yerleşen, geçerli bir imza taşıyan veya temiz bir programın içine DLL olarak giren zararlıları kaçırabilir.
- **Yazıları iyi şifrelenmiş hırsızları kaçırabilir.** "İz bulunamadı", dosyanın güvenli olduğu anlamına gelmez. `.rar` ve parolalı arşivlerin içine bakamaz.
- **Tuzaklar ve dosya nöbeti her hırsızı yakalamaz.** Yönetici olarak çalışan bir programı, Kapan da yönetici değilse tanıyamaz. İmzalı programların çoğu için alarm vermez. Bilgiyi dosyadan değil de açık Discord'un veya tarayıcının belleğinden ya da içine girerek alan bir hırsızı göremez.
- **Çalışmayı engellemez.** Yeni bir dosyaya bakması bir iki dakika, çalışan bir programı fark etmesi birkaç saniye sürebilir.
- **Yanlış alarm verebilir.** İmzasız küçük programlar "Şüpheli" görünebilir. Tanıyorsan "Güveniyorum" de.

Bir zararlı bulunduysa parolalarını **başka bir cihazdan** değiştir ve Defender ile tam tarama yap: program durdurulmadan önce bilgi çalmış olabilir.

## İndir

1. **[kapan.exe](https://github.com/bernartX3/kapan/releases/latest/download/kapan.exe)** dosyasını indir.
2. Aç. Kurulum gerekmez. Windows 10 veya 11 (64 bit) yeterlidir.

Kapan ücretli bir sertifikayla imzalı değil, bu yüzden Windows uyarı gösterebilir. Dosyayı yukarıdaki bağlantıdan indirdiysen "Ek bilgi" → "Yine de çalıştır" ile açabilirsin. Bütün sürümler ve SHA-256 özetleri [Releases](https://github.com/bernartX3/kapan/releases) sayfasındadır.

Pencereyi kapatınca koruma sürer. Tamamen kapatmak için saatin yanındaki simgeye sağ tıkla. Bilgisayarla birlikte başlaması için **Ayarlar**'daki kutuyu işaretle.

`kapan.exe --demo` arayüzü uydurma verilerle açar. `kapan-cli.exe` tek seferlik, salt okunur tarama yapar; `kapan-cli.exe mod.jar` yalnızca o dosyaya bakar. `--json` eklenebilir.

## Geliştirme

[Rust](https://rustup.rs) 1.95 veya üstü gerekir.

```
cargo test
cargo build --release
```

Testler gerçek süreç, dosya ve kayıt defteri kullanır. "Zararlı" rolünü testin kendi kopyası oynar: yalnızca bekler ya da sahte dosyaları okur; gerçek zararlı gerekmez.

| Dosya | Görevi |
| --- | --- |
| `src/rules.rs` | Tespit kuralları ve puanlar. Windows çağrısı yoktur |
| `src/content.rs` | Dosya içi analiz: jar, zip, exe ve betiklerde aranan izler |
| `src/win/` | Sistemi okuyan kod. Başka programlara dokunan tek dosya `remedy.rs`; tuzaklar `bait.rs` içinde |
| `src/app/` | Pencere, bildirimler ve arka plan taraması |

Yeni bir kural eklerken iki test yaz: yakalaması gereken durum ve rahat bırakması gereken en benzer masum durum. Depoya zararlı yazılım örneği **ekleme**.

Güvenlik açığı bildirmek için [SECURITY.md](SECURITY.md) dosyasına bak.

## Lisans

[MIT](LICENSE)
