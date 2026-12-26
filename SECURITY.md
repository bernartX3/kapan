# Güvenlik / Security

## Açık bildirme

Lütfen herkese açık issue açma. Depodaki **Security → Report a vulnerability** düğmesini kullan. Zararlı yazılım örneği ekleme; SHA-256 özeti yeterlidir.

Yanlış alarm ve kaçırılan davranışlar güvenlik açığı değildir, normal issue olarak açılabilir. `kapan-cli --json` çıktısını paylaşmadan önce kullanıcı adını ve kişisel yolları sil.

## Bilinen sınırlar

- Kapan kullanıcı yetkisiyle çalışır. Yönetici yetkili bir zararlı onu kapatabilir.
- Ayarlar ve karantina `%LOCALAPPDATA%\Kapan` altındadır; aynı kullanıcıyla çalışan bir program bunları değiştirebilir. Bu yüzden Kapan yönetici olarak açıkken tanımadığın bir karantina kaydını geri yükleme.
- Kurulu tuzak dosyaların listesi de aynı klasördedir. Kapan'ı özel olarak hedef alan bir zararlı bu listeyi okuyup tuzaklardan kaçınabilir.
- Karantinadaki dosyalar çalışmasın diye maskelenir, şifrelenmez.

## Reporting (English)

Please do not open a public issue. Use **Security → Report a vulnerability** in this repository. Do not attach malware samples; a SHA-256 hash is enough. False alarms and missed detections are regular issues, but remove your user name and personal paths from `kapan-cli --json` output before sharing it.

Known limits: malware running as administrator can close Kapan; settings and quarantine records in `%LOCALAPPDATA%\Kapan` can be changed by programs running as the same user, so do not restore an entry you do not recognise while Kapan runs as administrator; the list of bait files is stored there too, so malware written specifically against Kapan can read it and avoid them; quarantined files are masked, not encrypted.
