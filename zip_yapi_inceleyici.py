#!/usr/bin/env python3
"""
zip_yapi_inceleyici.py — Bayt Seviyesinde ZIP Yapısal İnceleyici (LFH / CD / EOCD)
Yazar: expo

PKWARE APPNOTE spesifikasyonuna göre bir ZIP arşivinin End of Central Directory (EOCD),
Central Directory (Merkezi Dizin) ve Local File Header (Yerel Dosya Başlığı) kayıtlarını
ham bayt düzeyinde ayrıştırır; ofsetleri, bayrakları, şifreleme durumunu ve iki farklı
dosya adı kopyasını yan yana raporlar.

Kullanım:
    python zip_yapi_inceleyici.py <arsiv.zip>
"""

import struct
import sys
from pathlib import Path

IMZA_LFH = b"PK\x03\x04"
IMZA_CD = b"PK\x01\x02"
IMZA_EOCD = b"PK\x05\x06"

SIKISTIRMA_ADLARI = {
    0: "Store (Sıkıştırmasız)",
    8: "Deflate",
    12: "BZIP2",
    14: "LZMA",
    99: "WinZip AES (AE-x)",
}


def ekstra_alanlari_oku(veri: bytes) -> dict[int, bytes]:
    """ZIP Extra Field bloklarını (Tag -> Veri) sözlüğü olarak döner."""
    sonuc: dict[int, bytes] = {}
    imlec = 0
    while imlec + 4 <= len(veri):
        etiket, uzunluk = struct.unpack_from("<HH", veri, imlec)
        imlec += 4
        if imlec + uzunluk > len(veri):
            break
        sonuc[etiket] = veri[imlec : imlec + uzunluk]
        imlec += uzunluk
    return sonuc


def eocd_bul(veri: bytes) -> tuple[int, tuple]:
    """Arşivin sonundaki geçerli EOCD (50 4B 05 06) kaydını bulur."""
    arama_baslangici = max(0, len(veri) - 65557)
    bitis = len(veri)
    while True:
        konum = veri.rfind(IMZA_EOCD, arama_baslangici, bitis)
        if konum < 0:
            raise ValueError("Geçerli EOCD (50 4B 05 06) kaydı bulunamadı.")
        if konum + 22 <= len(veri):
            yorum_uzunlugu = struct.unpack_from("<H", veri, konum + 20)[0]
            if konum + 22 + yorum_uzunlugu == len(veri):
                alanlar = struct.unpack_from("<4H2IH", veri, konum + 4)
                return konum, alanlar
        bitis = konum


def arsivi_incele(dosya_yolu: Path) -> None:
    veri = dosya_yolu.read_bytes()
    eocd_konum, eocd = eocd_bul(veri)
    disk_no, cd_disk, disk_kayit, toplam_kayit, cd_boyut, cd_ofset, yorum_uzunluk = eocd

    print("=" * 78)
    print(f"ZIP BAYT SEVİYESİ YAPISAL ANALİZ: {dosya_yolu.name} ({len(veri)} bayt)")
    print("=" * 78)
    print(f"[EOCD @ 0x{eocd_konum:08X}]")
    print(f"  Toplam Kayıt Sayısı   : {toplam_kayit} (Disk: {disk_no}, CD Disk: {cd_disk})")
    print(f"  Central Directory     : Ofset=0x{cd_ofset:08X}, Boyut={cd_boyut} bayt")
    print(f"  Arşiv Yorum Uzunluğu  : {yorum_uzunluk} bayt")
    print("-" * 78)

    imlec = cd_ofset
    for sira in range(1, toplam_kayit + 1):
        if imlec + 46 > eocd_konum or veri[imlec : imlec + 4] != IMZA_CD:
            print(f"[!] Kayıt #{sira}: Beklenmeyen Central Directory imzası (ofset 0x{imlec:08X})")
            break

        (
            _olusturan,
            _gereken,
            cd_bayrak,
            cd_yontem,
            _saat,
            _tarih,
            cd_crc,
            cd_sikisik,
            cd_acik,
            cd_ad_uz,
            cd_ek_uz,
            cd_yorum_uz,
            _bas_disk,
            _ic_oz,
            _dis_oz,
            lfh_ofset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", veri, imlec + 4)

        cd_kodlama = "utf-8" if (cd_bayrak & 0x0800) else "cp437"
        cd_ad_ham = veri[imlec + 46 : imlec + 46 + cd_ad_uz]
        cd_ad = cd_ad_ham.decode(cd_kodlama, errors="replace")
        cd_ekstra = ekstra_alanlari_oku(
            veri[imlec + 46 + cd_ad_uz : imlec + 46 + cd_ad_uz + cd_ek_uz]
        )

        # İlgili Local File Header (LFH) kaydını oku
        lfh_durum = "GEÇERLİ"
        lfh_ad = "<OKUNAMADI>"
        lfh_bayrak = 0
        lfh_ekstra: dict[int, bytes] = {}
        if lfh_ofset + 30 <= cd_ofset and veri[lfh_ofset : lfh_ofset + 4] == IMZA_LFH:
            (
                _lfh_surum,
                lfh_bayrak,
                _lfh_yontem,
                _lfh_saat,
                _lfh_tarih,
                _lfh_crc,
                _lfh_sikisik,
                _lfh_acik,
                lfh_ad_uz,
                lfh_ek_uz,
            ) = struct.unpack_from("<HHHHHIIIHH", veri, lfh_ofset + 4)
            lfh_kodlama = "utf-8" if (lfh_bayrak & 0x0800) else "cp437"
            lfh_ad_ham = veri[lfh_ofset + 30 : lfh_ofset + 30 + lfh_ad_uz]
            lfh_ad = lfh_ad_ham.decode(lfh_kodlama, errors="replace")
            lfh_ekstra = ekstra_alanlari_oku(
                veri[lfh_ofset + 30 + lfh_ad_uz : lfh_ofset + 30 + lfh_ad_uz + lfh_ek_uz]
            )
        else:
            lfh_durum = "GEÇERSİZ / BOZUK İMZA"

        sifreli_mi = bool(cd_bayrak & 0x0001) or bool(lfh_bayrak & 0x0001)
        uyusmazlik = cd_ad != lfh_ad

        print(f"[Kayıt #{sira}]")
        print(f"  Central Directory Ofset : 0x{imlec:08X} | Ad: '{cd_ad}' ({cd_ad_uz} bayt)")
        print(f"  Local File Header Ofset : 0x{lfh_ofset:08X} ({lfh_durum}) | Ad: '{lfh_ad}'")
        print(
            f"  Sıkıştırma / Boyut      : {SIKISTIRMA_ADLARI.get(cd_yontem, str(cd_yontem))} "
            f"| Sıkışık={cd_sikisik} B, Açık={cd_acik} B, CRC32=0x{cd_crc:08X}"
        )
        print(
            f"  Şifreleme Bayrağı       : {'EVET (Bit 0 aktif — Ad alanları yine de açık metin!)' if sifreli_mi else 'Hayır'}"
        )

        if 0x7075 in cd_ekstra or 0x7075 in lfh_ekstra:
            print("  [!] Unicode Path Extra Field (0x7075) tespit edildi!")

        if uyusmazlik:
            print(
                f"  [!!!] UYUŞMAZLIK TESPİTİ: CD='{cd_ad}' != LFH='{lfh_ad}' "
                "(Parser Differential Riski!)"
            )
        else:
            print("  [+] Tutarlılık          : LFH ve CD dosya adları birebir uyumlu.")
        print("-" * 78)

        imlec += 46 + cd_ad_uz + cd_ek_uz + cd_yorum_uz


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Kullanım: {sys.argv[0]} <arsiv.zip>")
        return 1
    yol = Path(sys.argv[1])
    if not yol.is_file():
        print(f"[-] Dosya bulunamadı: {yol}", file=sys.stderr)
        return 1
    try:
        arsivi_incele(yol)
        return 0
    except Exception as hata:
        print(f"[-] Ayrıştırma hatası: {hata}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
