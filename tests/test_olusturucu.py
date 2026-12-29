import struct
import sys
import zipfile
import zlib

import pytest

import zip_test_olusturucu as uretici


def _cd_ofseti(veri: bytes) -> int:
    eocd = veri.rfind(uretici.IMZA_EOCD)
    return struct.unpack_from("<I", veri, eocd + 16)[0]


def _cd_adi(veri: bytes) -> bytes:
    cd = _cd_ofseti(veri)
    assert veri[cd : cd + 4] == uretici.IMZA_CD
    ad_uz = struct.unpack_from("<H", veri, cd + 28)[0]
    return veri[cd + 46 : cd + 46 + ad_uz]


def _lfh_adi(veri: bytes) -> bytes:
    assert veri[:4] == uretici.IMZA_LFH
    ad_uz = struct.unpack_from("<H", veri, 26)[0]
    return veri[30 : 30 + ad_uz]


def test_insa_et_temiz_arsivi_zipfile_okur(tmp_path):
    icerik = "Merhaba şğüıöç, bu zararsız bir test metni.\n".encode("utf-8")
    veri = uretici.zip_arsivi_insa_et("belge.txt", "belge.txt", icerik)
    yol = tmp_path / "temiz.zip"
    yol.write_bytes(veri)
    with zipfile.ZipFile(yol) as zf:
        assert zf.namelist() == ["belge.txt"]
        assert zf.testzip() is None
        assert zf.read("belge.txt") == icerik
        bilgi = zf.getinfo("belge.txt")
        assert bilgi.compress_type == zipfile.ZIP_DEFLATED
        assert bilgi.flag_bits & 0x0800
        assert bilgi.file_size == len(icerik)
        assert bilgi.CRC == zlib.crc32(icerik) & 0xFFFFFFFF


def test_insa_et_baslik_alanlari_beklenen_degerleri_tasir():
    icerik = b"deneme icerigi " * 4
    veri = uretici.zip_arsivi_insa_et("belge.txt", "belge.txt", icerik)

    lfh = struct.unpack_from("<4sHHHHHIIIHH", veri, 0)
    assert lfh[0] == uretici.IMZA_LFH
    assert lfh[1] == 20
    assert lfh[2] == 0x0800
    assert lfh[3] == 8
    assert lfh[6] == zlib.crc32(icerik) & 0xFFFFFFFF
    assert lfh[8] == len(icerik)
    assert lfh[9] == len("belge.txt")
    assert lfh[10] == 0

    cd = _cd_ofseti(veri)
    merkezi = struct.unpack_from("<4sHHHHHHIIIHHHHHII", veri, cd)
    assert merkezi[0] == uretici.IMZA_CD
    assert merkezi[2] == 20
    assert merkezi[4] == 8
    assert merkezi[7] == zlib.crc32(icerik) & 0xFFFFFFFF
    assert merkezi[9] == len(icerik)
    assert merkezi[10] == len("belge.txt")
    assert merkezi[15] == 0x81A40000
    assert merkezi[16] == 0

    eocd = len(veri) - 22
    assert veri[eocd : eocd + 4] == uretici.IMZA_EOCD
    disk_no, cd_disk, disk_kayit, toplam_kayit, cd_boyut, cd_ofset, yorum_uz = struct.unpack_from(
        "<4H2IH", veri, eocd + 4
    )
    assert (disk_no, cd_disk, disk_kayit, toplam_kayit, yorum_uz) == (0, 0, 1, 1, 0)
    assert cd_ofset == cd
    assert cd_boyut == eocd - cd


def test_insa_et_lfh_ve_cd_adlarini_bagimsiz_yazar():
    icerik = b"ayni icerik"
    veri = uretici.zip_arsivi_insa_et("ornek_veri.txt", "rapor_2026.pdf", icerik)
    assert _lfh_adi(veri) == b"ornek_veri.txt"
    assert _cd_adi(veri) == b"rapor_2026.pdf"


def test_insa_et_bos_icerikle_de_gecerli_arsiv_uretir(tmp_path):
    veri = uretici.zip_arsivi_insa_et("bos.txt", "bos.txt", b"")
    yol = tmp_path / "bos_icerik.zip"
    yol.write_bytes(veri)
    with zipfile.ZipFile(yol) as zf:
        assert zf.testzip() is None
        assert zf.read("bos.txt") == b""


def test_insa_et_cd_ekstra_alanini_boyutlara_yansitir(tmp_path):
    ekstra = struct.pack("<HH", 0x5455, 1) + b"\x01"
    duz = uretici.zip_arsivi_insa_et("belge.txt", "belge.txt", b"icerik")
    ekstraki = uretici.zip_arsivi_insa_et("belge.txt", "belge.txt", b"icerik", extra_cd=ekstra)
    assert len(ekstraki) == len(duz) + len(ekstra)

    cd = _cd_ofseti(ekstraki)
    ad_uz, ek_uz = struct.unpack_from("<HH", ekstraki, cd + 28)
    assert (ad_uz, ek_uz) == (len("belge.txt"), len(ekstra))
    assert ekstraki[cd + 46 + ad_uz : cd + 46 + ad_uz + len(ekstra)] == ekstra

    eocd = len(ekstraki) - 22
    cd_boyut = struct.unpack_from("<I", ekstraki, eocd + 12)[0]
    assert cd_boyut == eocd - cd

    yol = tmp_path / "ekstraki.zip"
    yol.write_bytes(ekstraki)
    with zipfile.ZipFile(yol) as zf:
        assert zf.read("belge.txt") == b"icerik"


def test_unicode_path_extra_uret_yapisi():
    blok = uretici.unicode_path_extra_uret("rapor_2026.pdf", "gizli_hedef.txt")
    etiket, uzunluk = struct.unpack_from("<HH", blok, 0)
    assert etiket == 0x7075
    assert uzunluk == len(blok) - 4
    assert blok[4] == 1
    beklenen_crc = zlib.crc32("rapor_2026.pdf".encode("utf-8")) & 0xFFFFFFFF
    assert struct.unpack_from("<I", blok, 5)[0] == beklenen_crc
    assert blok[9:].decode("utf-8") == "gizli_hedef.txt"


def test_unicode_path_extra_uret_turkce_adi_utf8_kodlar():
    blok = uretici.unicode_path_extra_uret("özet.pdf", "çıktı_şğüö.pdf")
    assert blok[9:].decode("utf-8") == "çıktı_şğüö.pdf"


def test_unicode_path_extra_cd_ye_eklenince_zipfile_arsivi_yine_okur(tmp_path):
    ekstra = uretici.unicode_path_extra_uret("rapor_2026.pdf", "gizli_hedef.txt")
    veri = uretici.zip_arsivi_insa_et(
        "rapor_2026.pdf", "rapor_2026.pdf", b"icerik", extra_cd=ekstra
    )
    yol = tmp_path / "senaryo_c.zip"
    yol.write_bytes(veri)
    with zipfile.ZipFile(yol) as zf:
        assert zf.namelist() == ["rapor_2026.pdf"]
        assert zf.testzip() is None
        assert zf.read("rapor_2026.pdf") == b"icerik"


def test_adlar_farkliysa_zipfile_cd_adini_listeler_ama_okurken_hata_verir(tmp_path):
    veri = uretici.zip_arsivi_insa_et("ornek_veri.txt", "rapor_2026.pdf", b"icerik")
    yol = tmp_path / "senaryo_a.zip"
    yol.write_bytes(veri)
    with zipfile.ZipFile(yol) as zf:
        assert zf.namelist() == ["rapor_2026.pdf"]
        with pytest.raises(zipfile.BadZipFile):
            zf.read("rapor_2026.pdf")


def test_main_dort_arsiv_uretir(tmp_path, monkeypatch, capsys):
    hedef = tmp_path / "test_arsivleri"
    monkeypatch.setattr(sys, "argv", ["zip_test_olusturucu.py", str(hedef)])
    assert uretici.main() == 0
    beklenen = {
        "temiz_arsiv.zip": ["belge.txt"],
        "senaryo_a_cd_farkli.zip": ["rapor_2026.pdf"],
        "senaryo_b_lfh_farkli.zip": ["ornek_veri.txt"],
        "senaryo_c_unicode_extra.zip": ["rapor_2026.pdf"],
    }
    assert sorted(p.name for p in hedef.iterdir()) == sorted(beklenen)
    cikti = capsys.readouterr().out
    for ad, liste in beklenen.items():
        assert ad in cikti
        with zipfile.ZipFile(hedef / ad) as zf:
            assert zf.namelist() == liste


def test_uretilen_senaryolarda_adlar_dogru_kayittan_gelir(tmp_path, monkeypatch):
    hedef = tmp_path / "arsivler"
    monkeypatch.setattr(sys, "argv", ["zip_test_olusturucu.py", str(hedef)])
    assert uretici.main() == 0

    veri_a = (hedef / "senaryo_a_cd_farkli.zip").read_bytes()
    assert _lfh_adi(veri_a) == b"ornek_veri.txt"
    assert _cd_adi(veri_a) == b"rapor_2026.pdf"

    veri_b = (hedef / "senaryo_b_lfh_farkli.zip").read_bytes()
    assert _lfh_adi(veri_b) == b"rapor_2026.pdf"
    assert _cd_adi(veri_b) == b"ornek_veri.txt"

    veri_c = (hedef / "senaryo_c_unicode_extra.zip").read_bytes()
    cd = _cd_ofseti(veri_c)
    ek_uz = struct.unpack_from("<H", veri_c, cd + 30)[0]
    assert ek_uz > 0


def test_main_mevcut_klasorun_uzerine_yeniden_yazar(tmp_path, monkeypatch):
    hedef = tmp_path / "arsivler"
    hedef.mkdir()
    (hedef / "eski_dosya.txt").write_text("dokunma", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["zip_test_olusturucu.py", str(hedef)])
    assert uretici.main() == 0
    assert uretici.main() == 0
    assert (hedef / "eski_dosya.txt").read_text(encoding="utf-8") == "dokunma"
    assert len(list(hedef.glob("*.zip"))) == 4


def test_main_argumansiz_kullanim_yazar(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["zip_test_olusturucu.py"])
    assert uretici.main() == 1
    assert "Kullanım" in capsys.readouterr().out
