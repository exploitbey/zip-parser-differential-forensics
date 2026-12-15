#!/usr/bin/env python3
"""
zip_test_olusturucu.py — Kontrollü ZIP Ayrıştırıcı Tutarsızlığı (Parser Differential) Test Üreticisi
Yazar: expo

DLP, e-posta ağ geçidi, CI/CD boru hattı ve arşiv araçlarının (Python zipfile, 7-Zip,
Info-ZIP unzip, bsdtar/libarchive) ZIP başlıklarını nasıl ayrıştırdığını güvenli biçimde
test etmek için zararsız metin dosyaları içeren laboratuvar test arşivleri üretir.

Üretilen Test Arşivleri:
  1. temiz_arsiv.zip          -> Standart, tutarlı arşiv (LFH == CD)
  2. senaryo_a_cd_farkli.zip  -> Central Directory adı 'rapor_2026.pdf', Local Header adı 'ornek_veri.txt'
  3. senaryo_b_lfh_farkli.zip -> Local Header adı 'rapor_2026.pdf', Central Directory adı 'ornek_veri.txt'
  4. senaryo_c_sifreli.zip    -> Şifreleme bayrağı (Bit 0) işaretli örnek: veri şifreli olsa bile
                                 LFH ve CD ad alanlarının düz metin (plaintext) kaldığını gösterir.

Kullanım:
    python zip_test_olusturucu.py <cikti_klasoru>
"""

import struct
import sys
import zlib
from pathlib import Path

IMZA_LFH = b"PK\x03\x04"
IMZA_CD = b"PK\x01\x02"
IMZA_EOCD = b"PK\x05\x06"


def zip_arsivi_insa_et(
    lfh_dosya_adi: str,
    cd_dosya_adi: str,
    icerik: bytes,
    bayrak: int = 0x0800,
    extra_cd: bytes = b"",
) -> bytes:
    """
    PKWARE APPNOTE yapısına uygun tek dosyalı ZIP arşivini sıfırdan bayt bazında inşa eder.
    İstenirse LFH ve CD kayıtlarına farklı dosya adları yazılarak ayrıştırıcı testi yapılır.
    """
    lfh_ad_bayt = lfh_dosya_adi.encode("utf-8")
    cd_ad_bayt = cd_dosya_adi.encode("utf-8")

    crc32 = zlib.crc32(icerik) & 0xFFFFFFFF
    sikistirici = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    sikisik_veri = sikistirici.compress(icerik) + sikistirici.flush()

    # 1. Local File Header (30 bayt sabit başlık + LFH dosya adı)
    lfh = struct.pack(
        "<4sHHHHHIIIHH",
        IMZA_LFH,
        20,                  # Gereken sürüm (2.0)
        bayrak,              # Genel amaçlı bit bayrağı (0x0800 = UTF-8)
        8,                   # Sıkıştırma yöntemi: Deflate
        0x5821,              # Değişiklik saati (MS-DOS)
        0x5D8F,              # Değişiklik tarihi (MS-DOS)
        crc32,
        len(sikisik_veri),
        len(icerik),
        len(lfh_ad_bayt),
        0,                   # Extra field uzunluğu
    )
    lfh_bolumu = lfh + lfh_ad_bayt + sikisik_veri

    # 2. Central Directory Header (46 bayt sabit başlık + CD dosya adı + opsiyonel extra)
    cd_ofset = len(lfh_bolumu)
    cd = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        IMZA_CD,
        0x0314,              # Oluşturan sürüm (UNIX / 2.0)
        20,                  # Gereken sürüm
        bayrak,
        8,                   # Deflate
        0x5821,
        0x5D8F,
        crc32,
        len(sikisik_veri),
        len(icerik),
        len(cd_ad_bayt),
        len(extra_cd),
        0,                   # Yorum uzunluğu
        0,                   # Başlangıç disk no
        0,                   # İç dosya özellikleri
        0x81A40000,          # Dış dosya özellikleri (0644)
        0,                   # LFH göreli ofseti
    )
    cd_bolumu = cd + cd_ad_bayt + extra_cd

    # 3. End of Central Directory (22 bayt)
    eocd = struct.pack(
        "<4sHHHHIIH",
        IMZA_EOCD,
        0,                   # Bu disk numarası
        0,                   # CD başlangıç diski
        1,                   # Bu diskteki kayıt sayısı
        1,                   # Toplam kayıt sayısı
        len(cd_bolumu),      # CD boyutu
        cd_ofset,            # CD başlangıç ofseti
        0,                   # Yorum uzunluğu
    )

    return lfh_bolumu + cd_bolumu + eocd


def unicode_path_extra_uret(gercek_ad: str, alternatif_ad: str) -> bytes:
    """
    Info-ZIP Unicode Path Extra Field (Tag: 0x7075) bloğu üretir.
    Bazı ayrıştırıcılar CRC eşleştiğinde ana dosya adı yerine bu alanı kullanır.
    """
    ad_crc = zlib.crc32(gercek_ad.encode("utf-8")) & 0xFFFFFFFF
    alt_bayt = alternatif_ad.encode("utf-8")
    govde = struct.pack("<BI", 1, ad_crc) + alt_bayt
    return struct.pack("<HH", 0x7075, len(govde)) + govde


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Kullanım: {sys.argv[0]} <cikti_klasoru>")
        return 1

    hedef_klasor = Path(sys.argv[1])
    hedef_klasor.mkdir(parents=True, exist_ok=True)

    ornek_metin = (
        "Merhaba! Bu dosya ZIP Parser Differential (Ayrıştırıcı Tutarsızlığı)\n"
        "araştırma laboratuvarı için üretilmiş tamamen zararsız bir test metnidir.\n"
    ).encode("utf-8")

    # 1. Temiz ve tutarlı arşiv
    temiz = zip_arsivi_insa_et("belge.txt", "belge.txt", ornek_metin)
    (hedef_klasor / "temiz_arsiv.zip").write_bytes(temiz)

    # 2. Senaryo A: Central Directory adı farklı (CD = rapor_2026.pdf, LFH = ornek_veri.txt)
    senaryo_a = zip_arsivi_insa_et("ornek_veri.txt", "rapor_2026.pdf", ornek_metin)
    (hedef_klasor / "senaryo_a_cd_farkli.zip").write_bytes(senaryo_a)

    # 3. Senaryo B: Local File Header adı farklı (LFH = rapor_2026.pdf, CD = ornek_veri.txt)
    senaryo_b = zip_arsivi_insa_et("rapor_2026.pdf", "ornek_veri.txt", ornek_metin)
    (hedef_klasor / "senaryo_b_lfh_farkli.zip").write_bytes(senaryo_b)

    # 4. Senaryo C: Unicode Path Extra Field (0x7075) ile gizli ad çakışması
    extra_7075 = unicode_path_extra_uret("rapor_2026.pdf", "gizli_hedef.txt")
    senaryo_c = zip_arsivi_insa_et(
        "rapor_2026.pdf", "rapor_2026.pdf", ornek_metin, extra_cd=extra_7075
    )
    (hedef_klasor / "senaryo_c_unicode_extra.zip").write_bytes(senaryo_c)

    print(f"[+] 4 adet test arşivi '{hedef_klasor}' klasörüne üretildi:")
    for ad in [
        "temiz_arsiv.zip",
        "senaryo_a_cd_farkli.zip",
        "senaryo_b_lfh_farkli.zip",
        "senaryo_c_unicode_extra.zip",
    ]:
        boyut = (hedef_klasor / ad).stat().st_size
        print(f"    - {ad:<30} ({boyut} bayt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
