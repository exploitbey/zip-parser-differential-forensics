# ZIP Dosya Formatı İç Yapısı, Ayrıştırıcı Tutarsızlıkları (Parser Differentials) ve DFIR / Blue Team Tespiti

**Yazar:** expo  
**Repo:** https://github.com/exploitbey/zip-parser-differential-forensics

Bu laboratuvar; **PKWARE APPNOTE** spesifikasyonuna göre bir ZIP arşivinin neden aynı dosya adını iki ayrı açık metin (plaintext) kayıtta (**Local File Header** `50 4B 03 04` ve **Central Directory** `50 4B 01 02`) tuttuğunu, farklı arşiv ayrıştırıcılarının (**Python `zipfile` / 7-Zip / Info-ZIP** ile **`bsdtar` / `libarchive`**) bu iki kayıttan hangisine güvendiğini ve **Blue Team / DFIR** ekiplerinin bu tutarsızlıkları bayt seviyesinde nasıl tespit edebileceğini uçtan uca gösterir.

---

## Mimari ve Laboratuvar Modülleri

### 1. Ham Bayt Seviyesinde ZIP Yapısal İnceleyici (`zip_yapi_inceleyici.py`)
- Standart yüksek seviye kütüphanelere güvenmeden **EOCD (`PK\x05\x06`)**, **Central Directory (`PK\x01\x02`)** ve **Local File Header (`PK\x03\x04`)** kayıtlarını `struct` ile doğrudan bayt ofsetlerinden okur.
- İki dosya adı kopyasını, sıkıştırma yöntemini, şifreleme bitini (`Bit 0`) ve Info-ZIP Unicode Path (`0x7075`) ekstra alanını yan yana gösterir.

### 2. Kontrollü Parser-Differential Test Üreticisi (`zip_test_olusturucu.py`)
- DLP, e-posta ağ geçidi veya CI/CD tarayıcılarının ZIP ayrıştırma davranışını laboratuvarda güvenli biçimde doğrulamak için 4 zararsız test arşivi üretir:
  - `temiz_arsiv.zip` — Tutarlı standart arşiv (`LFH == CD`)
  - `senaryo_a_cd_farkli.zip` — Central Directory `rapor_2026.pdf`, Local Header `ornek_veri.txt`
  - `senaryo_b_lfh_farkli.zip` — Local Header `rapor_2026.pdf`, Central Directory `ornek_veri.txt`
  - `senaryo_c_unicode_extra.zip` — `0x7075` Unicode Path ekstra alan çakışması

### 3. Blue Team / DFIR Anomali Tarayıcısı (`zip_tutarlilik_tarayici.py`)
- Tek bir `.zip` dosyasını veya tüm klasörü tarayarak `LFH != CD` uyuşmazlıklarını, uzantı maskelemeyi, `0x7075` Unicode Path çakışmalarını, yinelenen kayıtları, ortak LFH ofsetlerini ve Path Traversal dizilerini yakalar.
- SIEM/SOAR entegrasyonu için `--json` çıktı modu sunar; anomali tespitinde sıfır olmayan çıkış kodu (`2`) döner.

### 4. Sıfır Bağımlılıklı C11 Başlık Okuyucusu (`zip_baslik_okuyucu.c`)
- `#pragma pack(push, 1)` ile hizalamasız PKWARE ikili yapılarını (`ZipYerelBaslik`, `ZipMerkeziBaslik`, `ZipEocdBaslik`) doğrudan bellek üzerinden okuyup yüksek hızda tutarlılık denetimi yapar.

---

## Hızlı Başlangıç ve Test

```bash
# Test arşivlerini üret
python3 zip_test_olusturucu.py test_arsivleri

# Bayt seviyesinde incele
python3 zip_yapi_inceleyici.py test_arsivleri/senaryo_a_cd_farkli.zip

# Python zipfile (Central Directory okur) vs bsdtar/libarchive (Local Header okur) farkını gözlemle
python3 -m zipfile -l test_arsivleri/senaryo_a_cd_farkli.zip
bsdtar -tf test_arsivleri/senaryo_a_cd_farkli.zip

# Blue Team anomali taramasını çalıştır
python3 zip_tutarlilik_tarayici.py test_arsivleri
```

---

## Dosyalar

| Dosya | Açıklama |
| :--- | :--- |
| `zip_yapi_inceleyici.py` | Bayt düzeyinde LFH, CD, EOCD ve Extra Field inceleyici |
| `zip_test_olusturucu.py` | Kontrollü Parser Differential laboratuvar arşiv üreticisi |
| `zip_tutarlilik_tarayici.py` | Blue Team / DFIR tutarlılık ve anomali tarayıcısı (`--json` destekli) |
| `zip_baslik_okuyucu.c` | Sıfır bağımlılıklı C11 packed struct ZIP başlık denetçisi |
| `Makefile` | C derleme ve otomatik laboratuvar test yapılandırması |

---

*Bu çalışma tamamen dosya formatı mühendisliği, adli bilişim (DFIR) ve savunma (Blue Team) araştırmaları amacıyla hazırlanmıştır.*
