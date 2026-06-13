# Güvenli Kanal Protokolü: Hibrit Kriptografi ve Güvenli Haberleşme Simülasyonu

Bu proje, raw TCP soketleri üzerinden çalışan uçtan uca güvenli bir haberleşme protokolünün **.NET 8 ve WinForms** kullanılarak gerçekleştirilmiş mimari bir simülasyonudur. Proje; dijital sertifikalar üreten bağımsız bir Sertifika Otoritesi (CA), çok aşamalı kriptografik el sıkışma (handshake) altyapısı ve AES-GCM ile şifrelenmiş kimlik doğrulamalı bir mesajlaşma katmanını barındırmaktadır.

**⚠️ Akademik ve Eğitim Odaklı Proje Bildirimi:** Bu çalışma, **BIM 437 Bilgisayar ve Ağ Güvenliği** dersi dönem projesi kapsamında siber güvenlik prensiplerini ve kriptografik protokollerin ağ üzerindeki akışlarını somutlaştırmak amacıyla geliştirilmiştir. Ticari veya endüstriyel üretim ortamları (production) için tasarlanmış profesyonel bir ürün olmayıp, tamamen eğitim ve laboratuvar simülasyonu mantığıyla kurgulanmıştır.

---

## 🔒 Protokol Mimarisi ve Güvenlik Özellikleri

Proje, yönergelere sadık kalınarak 3 ana varlık (Sertifika Otoritesi, İstemci 1 ve İstemci 2) arasında şu kriptografik süreçleri simüle eder:

### 1. Sertifika Otoritesi (CA) Altyapısı
* **Anahtar Yönetimi:** CA, asimetrik şifreleme ve imzalama işlemleri için güçlü bir standart olan **RSA-3072** bit anahtar çifti kullanır.
* **Dijital İmza Güvenliği:** İstemcilerin gönderdiği CSR (Sertifika İmza Talebi) doğrultusunda üretilen JSON formatındaki sertifikalar, CA'in gizli anahtarı (private key) ile modern bir standart olan **RSA-PSS + SHA-256** algoritması kullanılarak dijital olarak imzalanır.
* **Karşılıklı Doğrulama:** İstemciler (Client1 ve Client2) birbirleriyle bağlantı kurduğunda sertifikalarını takas eder. Güvenli kanal kurulumuna geçmeden önce hem sertifikanın geçerlilik tarihini (notBefore/notAfter) hem de CA'in dijital imzasını kesin bir şekilde doğrular.

### 2. Çok Aşamalı Hibrit El Sıkışma (Handshake) Protokolü
Ağ üzerindeki tarafların canlılığını (liveness), kimlik doğruluğunu ve ortak gizli anahtarların güvenli transferini sağlamak için şu adımlar işletilir:
* **Aşama 1 (Sertifika Değişimi):** Başlatıcı (Client1) ve Yanıtlayıcı (Client2) soket bağlantısı kurarak CA tarafından imzalanmış sertifikalarını karşılıklı olarak gönderir.
* **Aşama 2 (Master Key - $Km$ Takası):** Karşılıklı canlılık ve kimlik doğrulaması için 16-byte rastgele noncelar ($N_1, N_2$) **RSA-OAEP-SHA256** ile şifrelenerek takas edilir. Ana Kriptografik Anahtar ($Km$), Client1 tarafından üretilir, kaynağını kanıtlamak için Client1'in private key'i ile imzalanır ve geçici bir simetrik anahtar ($K_{tmp}$) vasıtasıyla **hibrit şifreleme (Hybrid Encryption)** zarfı içinde Client2'ye güvenli bir şekilde aktarılır.
* **Aşama 3 (Oturum Anahtarı - $Ks$ Türetilmesi):** $Km$ anahtarı kullanılarak nihai oturum anahtarı ($Ks$) türetilir. Nonceların bir özet fonksiyonundan ($f(x)$ - SHA256'nın ilk 16 byte'ı) geçirilmesiyle karşılıklı olarak doğrulanır ve anahtar sızıntısı önlenir.

### 3. Simetrik Şifreli Mesajlaşma Katmanı
* **Gelişmiş Şifreleme Bloğu:** Handshake başarıyla tamamlandıktan sonra tüm veri trafiği, hem gizlilik hem de veri bütünlüğü (AEAD) sağlayan **AES-GCM (256-bit)** algoritması ile şifrelenir.
* **Yineleme (Replay) ve Sıra Bozulması Koruması:** Paketlerin ağda yakalanıp tekrar gönderilmesini engellemek için katı bir mesaj sayacı (`Ctr`) mekanizması uygulanır. AES-GCM'in **AAD (Ek Kimlik Doğrulama Verisi)** özelliği kullanılarak mesajın bağlamı gönderen kişiye ve sayaç numarasına (`"${From}|${Ctr}"`) kriptografik olarak bağlanır. Bu sayede paket manipülasyonları veya replay saldırıları tamamen engellenir.

---

## 🛠️ Teknolojik Altyapı ve Gereksinimler

* **Dil ve Framework:** C# / .NET 8.0 (Windows Forms)
* **Kriptografi Kütüphanesi:** `System.Security.Cryptography`
* **Serileştirme:** `System.Text.Json`
* **TCP Framing (Ağ Çerçeveleme):** Soket akışlarında verilerin birbirine karışmasını engellemek amacıyla 4-byte big-endian uzunluk ön eki (length prefix) mimarisi (`NetFraming`) uygulanmıştır.
* **Kod Tabanlı UI Tasarımı:** Standart designer (`.Designer.cs`) dosyalarına bağımlı olmadan, çoklu ekran çözünürlüklerindeki (DPI) kayma ve çizim problemlerini önlemek amacıyla tamamen kod tabanlı dinamik yerleşim (`TableLayoutPanel` ve `FlowLayoutPanel`) mimarisi kullanılmıştır.

---

## 📸 Uygulama Ekran Görüntüleri

Projenin yerel simülasyon adımlarına, Sertifika Otoritesi (CA) sunucu başlatma aşamasına, asimetrik el sıkışma süreçlerine ve gerçek zamanlı AES-GCM şifreli mesajlaşma akışlarına ait arayüz görselleri aşağıda yer almaktadır:

| Bileşen / Rol | Arayüz Önizlemesi |
|---|---|
| **Sertifika Otoritesi (CA)** | <img src="img/CAApp.png" width="500"/> |
| **Client 1 (Başlatıcı / Initiator)** | <img src="img/Client1App.png" width="500"/> |
| **Client 2 (Yanıtlayıcı / Responder)** | <img src="img/Client2App.png" width="500"/> |

---

## 🚀 Projeyi Yerel Ortamda Çalıştırma

1. Projeyi yerel ortamınıza klonlayın veya indirin.
2. Dinamik olarak üretilen gizli anahtarların ve sertifika çıktılarının Git geçmişine commitlenmesini engellemek için kök dizindeki `.gitignore` dosyasının etkin olduğundan emin olun.
3. Önce **CAApp** uygulamasını başlatın, "Generate CA Keys" butonuna basarak kök anahtarları üretin ve "Start Server" ile dinlemeye alın.
4. **Client1App** ve **Client2App** uygulamalarını başlatın. CA IP adresini girerek (Yerel test için `127.0.0.1` ve varsayılan port `5050`) sertifikalarınızı talep edin.
5. İstemciler üzerinde dinleme portlarını ve peer IP ayarlarını yaparak "Start Handshake" butonuna basın. Güvenli kanal kurulduktan sonra şifreli mesajlaşmaya başlayabilirsiniz.