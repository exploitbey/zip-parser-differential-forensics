import struct
import sys
import zlib

import pytest

import zip_test_olusturucu as uretici
import zip_yapi_inceleyici as inceleyici


def _temiz_zip(ad="belge.txt", icerik=b"merhaba"):
    return uretici.zip_arsivi_insa_et(ad, ad, icerik)


def test_ekstra_alanlari_oku_birden_fazla_blok():
    ham = (
        struct.pack("<HH", 0x5455, 3)
        + b"\x01\x02\x03"
        + struct.pack("<HH", 0x7875, 2)
        + b"\xaa\xbb"
    )
    assert inceleyici.ekstra_alanlari_oku(ham) == {
        0x5455: b"\x01\x02\x03",
        0x7875: b"\xaa\xbb",
    }


def test_ekstra_alanlari_oku_bos_veri():
    assert inceleyici.ekstra_alanlari_oku(b"") == {}


def test_ekstra_alanlari_oku_yarim_kalan_bloku_yok_sayar():
    ham = struct.pack("<HH", 0x5455, 4) + b"\x01\x02"
    assert inceleyici.ekstra_alanlari_oku(ham) == {}


def test_ekstra_alanlari_oku_uzunluk_alani_bozuk_blogu_atlar():
    ham = struct.pack("<HH", 0x7075, 10) + b"kisa"
    assert inceleyici.ekstra_alanlari_oku(ham) == {}


def test_eocd_bul_yorumlu_arsivde_dogru_konumu_doner():
    temel = _temiz_zip()
    yorum = b"bu bir arsiv yorumu"
    veri = temel[:-2] + struct.pack("<H", len(yorum)) + yorum
    konum, alanlar = inceleyici.eocd_bul(veri)
    assert konum == len(veri) - 22 - len(yorum)
    assert alanlar[3] == 1
    assert alanlar[6] == len(yorum)


def test_eocd_bul_yorum_icindeki_sahte_imzayi_atlar():
    temel = _temiz_zip()
    yorum = b"sahte " + inceleyici.IMZA_EOCD + b"x" * 12
    veri = temel[:-2] + struct.pack("<H", len(yorum)) + yorum
    konum, alanlar = inceleyici.eocd_bul(veri)
    assert konum == len(veri) - 22 - len(yorum)
    assert alanlar[6] == len(yorum)


def test_eocd_bul_imzasiz_veride_hata_verir():
    with pytest.raises(ValueError, match="EOCD"):
        inceleyici.eocd_bul(b"PK\x03\x04" + b"\x00" * 40)


def test_eocd_bul_kisa_veride_hata_verir():
    with pytest.raises(ValueError):
        inceleyici.eocd_bul(b"kisa")


def test_arsivi_incele_temiz_arsivde_tutarli_rapor_urer(tmp_path, capsys):
    yol = tmp_path / "temiz_arsiv.zip"
    yol.write_bytes(_temiz_zip())
    inceleyici.arsivi_incele(yol)
    cikti = capsys.readouterr().out
    assert "ZIP BAYT SEVİYESİ YAPISAL ANALİZ: temiz_arsiv.zip" in cikti
    assert "Ad: 'belge.txt'" in cikti
    assert "Deflate" in cikti
    assert "Şifreleme Bayrağı       : Hayır" in cikti
    assert "LFH ve CD dosya adları birebir uyumlu." in cikti
    assert "UYUŞMAZLIK" not in cikti


def test_arsivi_incele_cd_adi_farkliysa_uyusmazlik_bildirir(tmp_path, capsys):
    yol = tmp_path / "senaryo_a_cd_farkli.zip"
    yol.write_bytes(uretici.zip_arsivi_insa_et("ornek_veri.txt", "rapor_2026.pdf", b"icerik"))
    inceleyici.arsivi_incele(yol)
    cikti = capsys.readouterr().out
    assert "Central Directory Ofset : 0x" in cikti
    assert "| Ad: 'rapor_2026.pdf' (14 bayt)" in cikti
    assert "Ad: 'ornek_veri.txt'" in cikti
    assert "CD='rapor_2026.pdf' != LFH='ornek_veri.txt'" in cikti
    assert "UYUŞMAZLIK TESPİTİ" in cikti


def test_arsivi_incele_unicode_extra_ve_sifreleme_bayragini_yazar(tmp_path, capsys):
    extra = uretici.unicode_path_extra_uret("rapor_2026.pdf", "gizli_hedef.txt")
    veri = uretici.zip_arsivi_insa_et(
        "rapor_2026.pdf", "rapor_2026.pdf", b"icerik", bayrak=0x0801, extra_cd=extra
    )
    yol = tmp_path / "senaryo_c_unicode_extra.zip"
    yol.write_bytes(veri)
    inceleyici.arsivi_incele(yol)
    cikti = capsys.readouterr().out
    assert "Unicode Path Extra Field (0x7075) tespit edildi!" in cikti
    assert "EVET (Bit 0 aktif" in cikti
    assert "LFH ve CD dosya adları birebir uyumlu." in cikti


def test_arsivi_incele_bozuk_lfh_imzasini_bildirir(tmp_path, capsys):
    veri = bytearray(_temiz_zip())
    veri[0:4] = b"XXXX"
    yol = tmp_path / "bozuk_lfh.zip"
    yol.write_bytes(bytes(veri))
    inceleyici.arsivi_incele(yol)
    cikti = capsys.readouterr().out
    assert "(GEÇERSİZ / BOZUK İMZA)" in cikti
    assert "CD='belge.txt' != LFH='<OKUNAMADI>'" in cikti


def _cp437_zip(ad: str, icerik: bytes) -> bytes:
    ad_bayt = ad.encode("cp437")
    crc = zlib.crc32(icerik) & 0xFFFFFFFF
    sikistirici = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-15)
    sikisik = sikistirici.compress(icerik) + sikistirici.flush()
    lfh = struct.pack(
        "<4sHHHHHIIIHH",
        inceleyici.IMZA_LFH, 20, 0, 8, 0, 0, crc, len(sikisik), len(icerik), len(ad_bayt), 0,
    ) + ad_bayt + sikisik
    cd = struct.pack(
        "<4sHHHHHHIIIHHHHHII",
        inceleyici.IMZA_CD, 0x0314, 20, 0, 8, 0, 0, crc, len(sikisik), len(icerik),
        len(ad_bayt), 0, 0, 0, 0, 0, 0,
    ) + ad_bayt
    eocd = struct.pack("<4sHHHHIIH", inceleyici.IMZA_EOCD, 0, 0, 1, 1, len(cd), len(lfh), 0)
    return lfh + cd + eocd


def test_arsivi_incele_utf8_bayragi_olmayan_adi_cp437_cozer(tmp_path, capsys):
    ad = "rapor_ç.txt"
    yol = tmp_path / "cp437.zip"
    yol.write_bytes(_cp437_zip(ad, b"icerik"))
    inceleyici.arsivi_incele(yol)
    cikti = capsys.readouterr().out
    assert "Ad: 'rapor_ç.txt'" in cikti
    assert "LFH ve CD dosya adları birebir uyumlu." in cikti


def test_main_argumansiz_kullanim_yazar(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["zip_yapi_inceleyici.py"])
    assert inceleyici.main() == 1
    assert "Kullanım" in capsys.readouterr().out


def test_main_olmayan_dosyada_hata_doner(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["zip_yapi_inceleyici.py", str(tmp_path / "yok.zip")])
    assert inceleyici.main() == 1
    assert "Dosya bulunamadı" in capsys.readouterr().err


def test_main_zip_olmayan_dosyada_ayristirma_hatasi_doner(tmp_path, monkeypatch, capsys):
    yol = tmp_path / "bos.zip"
    yol.write_bytes(b"bu bir zip degil")
    monkeypatch.setattr(sys, "argv", ["zip_yapi_inceleyici.py", str(yol)])
    assert inceleyici.main() == 1
    assert "Ayrıştırma hatası" in capsys.readouterr().err


def test_main_gecerli_arsivde_sifir_doner(tmp_path, monkeypatch, capsys):
    yol = tmp_path / "temiz.zip"
    yol.write_bytes(_temiz_zip())
    monkeypatch.setattr(sys, "argv", ["zip_yapi_inceleyici.py", str(yol)])
    assert inceleyici.main() == 0
    assert "temiz.zip" in capsys.readouterr().out
