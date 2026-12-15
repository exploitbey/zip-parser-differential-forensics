#!/usr/bin/env python3
"""
zip_tutarlilik_tarayici.py — Blue Team / DFIR ZIP Parser-Differential Anomali Tarayıcısı
Yazar: expo

E-posta ağ geçitleri, DLP sistemleri, SOC analistleri ve CI/CD güvenlik kontrolleri için
ZIP arşivlerini ham bayt düzeyinde denetler. Aşağıdaki anomalileri otomatik yakalar:
  - [KRİTİK] Local File Header (LFH) ile Central Directory (CD) dosya adı uyuşmazlığı
  - [KRİTİK] LFH ve CD arasında farklı dosya uzantısı (Uzantı Maskeleme / Spoofing)
  - [KRİTİK] Yol atlama (Path Traversal: ../, mutlak yol, NUL baytı)
  - [KRİTİK] Aynı LFH ofsetine işaret eden çoklu CD kaydı veya yinelenen dosya adları
  - [YÜKSEK] Info-ZIP Unicode Path Extra Field (0x7075) ad çakışması
  - [ORTA]   Şifreli kayıt (Metadata şifresiz olduğu için uzantı güvenilmezdir)

Kullanım:
    python zip_tutarlilik_tarayici.py <dosya_veya_klasor> [--json]
"""

import argparse
import json
import os
import struct
import sys
from pathlib import Path

IMZA_LFH = b"PK\x03\x04"
IMZA_CD = b"PK\x01\x02"
IMZA_EOCD = b"PK\x05\x06"


def ekstra_alanlari_coz(veri: bytes) -> dict[int, bytes]:
    alanlar: dict[int, bytes] = {}
    i = 0
    while i + 4 <= len(veri):
        tag, uzunluk = struct.unpack_from("<HH", veri, i)
        i += 4
        if i + uzunluk > len(veri):
            break
        alanlar[tag] = veri[i : i + uzunluk]
        i += uzunluk
    return alanlar


def eocd_konumu_bul(veri: bytes) -> int:
    baslangic = max(0, len(veri) - 65557)
    bitis = len(veri)
    while True:
        konum = veri.rfind(IMZA_EOCD, baslangic, bitis)
        if konum < 0:
            raise ValueError("Geçerli EOCD kaydı yok.")
        if konum + 22 <= len(veri):
            yorum_uz = struct.unpack_from("<H", veri, konum + 20)[0]
            if konum + 22 + yorum_uz == len(veri):
                return konum
        bitis = konum


def yol_guvenli_mi(ad: str) -> bool:
    if "\x00" in ad or ad.startswith("/") or ad.startswith("\\"):
        return False
    parcalar = ad.replace("\\", "/").split("/")
    return ".." not in parcalar


def zip_dosyasi_tara(dosya_yolu: Path) -> dict:
    bulgular: list[dict] = []
    veri = dosya_yolu.read_bytes()

    try:
        eocd_pos = eocd_konumu_bul(veri)
    except ValueError as exc:
        return {
            "dosya": str(dosya_yolu),
            "durum": "HATA",
            "hata": str(exc),
            "bulgular": [],
        }

    _, _, _, toplam_kayit, cd_boyut, cd_ofset, _ = struct.unpack_from("<4H2IH", veri, eocd_pos + 4)

    if cd_ofset + cd_boyut != eocd_pos:
        bulgular.append(
            {
                "seviye": "YÜKSEK",
                "kod": "EOCD_OFSET_SAPMASI",
                "detay": f"CD bitişi (0x{cd_ofset + cd_boyut:X}) ile EOCD başlangıcı (0x{eocd_pos:X}) örtüşmüyor.",
            }
        )

    gorulen_cd_adlari: set[str] = set()
    gorulen_lfh_ofsetleri: set[int] = set()
    imlec = cd_ofset

    for indeks in range(1, toplam_kayit + 1):
        if imlec + 46 > eocd_pos or veri[imlec : imlec + 4] != IMZA_CD:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "BOZUK_CD_KAYDI",
                    "detay": f"Kayıt #{indeks} için ofset 0x{imlec:X} adresinde geçerli PK0102 imzası yok.",
                }
            )
            break

        cd_bayrak = struct.unpack_from("<H", veri, imlec + 8)[0]
        cd_ad_uz, cd_ek_uz, cd_yorum_uz = struct.unpack_from("<3H", veri, imlec + 28)
        lfh_ofset = struct.unpack_from("<I", veri, imlec + 42)[0]

        cd_kodlama = "utf-8" if (cd_bayrak & 0x0800) else "cp437"
        cd_ad = veri[imlec + 46 : imlec + 46 + cd_ad_uz].decode(cd_kodlama, errors="replace")
        cd_ekstra = ekstra_alanlari_coz(
            veri[imlec + 46 + cd_ad_uz : imlec + 46 + cd_ad_uz + cd_ek_uz]
        )

        # Yinelenen ad veya paylaşılan LFH kontrolü
        if cd_ad in gorulen_cd_adlari:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "YINELENEN_DOSYA_ADI",
                    "detay": f"Central Directory içinde aynı dosya adı birden fazla kez geçiyor: '{cd_ad}'",
                }
            )
        gorulen_cd_adlari.add(cd_ad)

        if lfh_ofset in gorulen_lfh_ofsetleri:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "ORTAK_LFH_OFSETI",
                    "detay": f"Birden fazla CD kaydı aynı LFH ofsetine (0x{lfh_ofset:X}) işaret ediyor.",
                }
            )
        gorulen_lfh_ofsetleri.add(lfh_ofset)

        if not yol_guvenli_mi(cd_ad):
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "PATH_TRAVERSAL_CD",
                    "detay": f"Central Directory içinde tehlikeli yol dizisi: '{cd_ad}'",
                }
            )

        # LFH inceleme
        if lfh_ofset + 30 > cd_ofset or veri[lfh_ofset : lfh_ofset + 4] != IMZA_LFH:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "GECERSIZ_LFH",
                    "detay": f"Kayıt '{cd_ad}' için LFH ofseti (0x{lfh_ofset:X}) geçersiz.",
                }
            )
        else:
            lfh_bayrak = struct.unpack_from("<H", veri, lfh_ofset + 6)[0]
            lfh_ad_uz, lfh_ek_uz = struct.unpack_from("<HH", veri, lfh_ofset + 26)
            lfh_kodlama = "utf-8" if (lfh_bayrak & 0x0800) else "cp437"
            lfh_ad = veri[lfh_ofset + 30 : lfh_ofset + 30 + lfh_ad_uz].decode(
                lfh_kodlama, errors="replace"
            )
            lfh_ekstra = ekstra_alanlari_coz(
                veri[lfh_ofset + 30 + lfh_ad_uz : lfh_ofset + 30 + lfh_ad_uz + lfh_ek_uz]
            )

            if not yol_guvenli_mi(lfh_ad):
                bulgular.append(
                    {
                        "seviye": "KRİTİK",
                        "kod": "PATH_TRAVERSAL_LFH",
                        "detay": f"Local File Header içinde tehlikeli yol dizisi: '{lfh_ad}'",
                    }
                )

            if cd_ad != lfh_ad:
                cd_uzanti = os.path.splitext(cd_ad)[1].lower()
                lfh_uzanti = os.path.splitext(lfh_ad)[1].lower()
                bulgular.append(
                    {
                        "seviye": "KRİTİK",
                        "kod": "LFH_CD_AD_UYUSMAZLIGI",
                        "detay": f"Parser Differential! CD='{cd_ad}' vs LFH='{lfh_ad}'",
                    }
                )
                if cd_uzanti != lfh_uzanti:
                    bulgular.append(
                        {
                            "seviye": "KRİTİK",
                            "kod": "UZANTI_MASKELEME",
                            "detay": f"Farklı dosya uzantıları! CD='{cd_uzanti}' vs LFH='{lfh_uzanti}'",
                        }
                    )

            # Unicode Path Extra Field (0x7075) kontrolü
            for kaynak, extra_map in (("CD", cd_ekstra), ("LFH", lfh_ekstra)):
                if 0x7075 in extra_map and len(extra_map[0x7075]) > 5:
                    unicode_ad = extra_map[0x7075][5:].decode("utf-8", errors="replace")
                    if unicode_ad != cd_ad or unicode_ad != lfh_ad:
                        bulgular.append(
                            {
                                "seviye": "YÜKSEK",
                                "kod": "UNICODE_EXTRA_CAKISMASI",
                                "detay": (
                                    f"{kaynak} içindeki 0x7075 Unicode Path ('{unicode_ad}') "
                                    f"ana ad ile ('{cd_ad}') uyuşmuyor!"
                                ),
                            }
                        )

            if (cd_bayrak & 0x0001) or (lfh_bayrak & 0x0001):
                bulgular.append(
                    {
                        "seviye": "ORTA",
                        "kod": "SIFRELI_ARSIV_ACIK_METADATA",
                        "detay": f"'{cd_ad}' şifreli; dosya adı alanları korumasız düz metin olarak saklanıyor.",
                    }
                )

        imlec += 46 + cd_ad_uz + cd_ek_uz + cd_yorum_uz

    durum = "TEMİZ" if not bulgular else "ŞÜPHELİ"
    return {
        "dosya": str(dosya_yolu),
        "kayit_sayisi": toplam_kayit,
        "durum": durum,
        "bulgular": bulgular,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Blue Team / DFIR ZIP Parser-Differential Anomali Tarayıcısı"
    )
    parser.add_argument("hedef", type=Path, help="Taranacak .zip dosyası veya klasör")
    parser.add_argument("--json", action="store_true", help="Çıktıyı SIEM/SOAR uyumlu JSON olarak ver")
    args = parser.parse_args()

    if args.hedef.is_dir():
        dosyalar = sorted(args.hedef.glob("*.zip"))
    elif args.hedef.is_file():
        dosyalar = [args.hedef]
    else:
        print(f"[-] Hedef bulunamadı: {args.hedef}", file=sys.stderr)
        return 1

    raporlar = [zip_dosyasi_tara(d) for d in dosyalar]

    if args.json:
        print(json.dumps(raporlar, ensure_ascii=False, indent=2))
    else:
        print("=" * 78)
        print("BLUE TEAM / DFIR — ZIP AYRIŞTIRICI TUTARLILIK TARAMA RAPORU")
        print("=" * 78)
        for r in raporlar:
            simge = "[+]" if r["durum"] == "TEMİZ" else "[!]"
            print(f"{simge} {Path(r['dosya']).name:<32} | Durum: {r['durum']} | Bulgu: {len(r['bulgular'])}")
            for b in r["bulgular"]:
                print(f"      - [{b['seviye']}] {b['kod']}: {b['detay']}")
        print("=" * 78)

    # Herhangi bir şüpheli dosya varsa CI/CD veya gateway için sıfır olmayan çıkış kodu dön
    supheli_var = any(r["durum"] != "TEMİZ" for r in raporlar)
    return 2 if supheli_var else 0


if __name__ == "__main__":
    sys.exit(main())
