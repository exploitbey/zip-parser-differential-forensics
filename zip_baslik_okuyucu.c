/*
 * zip_baslik_okuyucu.c — Sıfır Bağımlılıklı C11 ZIP Bayt Başlık Okuyucusu ve Tutarlılık Denetçisi
 * Yazar: expo
 *
 * PKWARE APPNOTE spesifikasyonundaki packed (hizalamasız) ikili yapıları doğrudan
 * bellek üzerinden okuyarak Local File Header (0x04034B50) ile Central Directory
 * (0x02014B50) dosya adlarını karşılaştırır.
 *
 * Derleme (Linux / GCC veya Clang):
 *   gcc -O2 -Wall -Wextra -std=c11 -o zip_baslik_okuyucu zip_baslik_okuyucu.c
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMZA_LFH  0x04034B50U
#define IMZA_CD   0x02014B50U
#define IMZA_EOCD 0x06054B50U

#pragma pack(push, 1)
typedef struct {
    uint32_t imza;
    uint16_t gereken_surum;
    uint16_t bayrak;
    uint16_t yontem;
    uint16_t saat;
    uint16_t tarih;
    uint32_t crc32;
    uint32_t sikisik_boyut;
    uint32_t acik_boyut;
    uint16_t ad_uzunluk;
    uint16_t ekstra_uzunluk;
} ZipYerelBaslik;

typedef struct {
    uint32_t imza;
    uint16_t olusturan_surum;
    uint16_t gereken_surum;
    uint16_t bayrak;
    uint16_t yontem;
    uint16_t saat;
    uint16_t tarih;
    uint32_t crc32;
    uint32_t sikisik_boyut;
    uint32_t acik_boyut;
    uint16_t ad_uzunluk;
    uint16_t ekstra_uzunluk;
    uint16_t yorum_uzunluk;
    uint16_t disk_baslangic;
    uint16_t ic_ozellik;
    uint32_t dis_ozellik;
    uint32_t lfh_ofset;
} ZipMerkeziBaslik;

typedef struct {
    uint32_t imza;
    uint16_t disk_no;
    uint16_t cd_disk;
    uint16_t disk_kayit;
    uint16_t toplam_kayit;
    uint32_t cd_boyut;
    uint32_t cd_ofset;
    uint16_t yorum_uzunluk;
} ZipEocdBaslik;
#pragma pack(pop)

static uint8_t *dosyayi_yukle(const char *yol, size_t *boyut_cikti) {
    FILE *fp = fopen(yol, "rb");
    if (!fp) {
        perror("[-] Dosya acilamadi");
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long uzunluk = ftell(fp);
    if (uzunluk <= 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    uint8_t *tampon = (uint8_t *)malloc((size_t)uzunluk);
    if (!tampon) {
        fclose(fp);
        return NULL;
    }
    if (fread(tampon, 1, (size_t)uzunluk, fp) != (size_t)uzunluk) {
        free(tampon);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *boyut_cikti = (size_t)uzunluk;
    return tampon;
}

static const ZipEocdBaslik *eocd_bul(const uint8_t *veri, size_t boyut, size_t *eocd_ofset) {
    if (boyut < sizeof(ZipEocdBaslik)) return NULL;
    size_t en_geri = (boyut > 65557) ? (boyut - 65557) : 0;

    for (size_t i = boyut - sizeof(ZipEocdBaslik); ; i--) {
        const ZipEocdBaslik *e = (const ZipEocdBaslik *)(veri + i);
        if (e->imza == IMZA_EOCD && i + sizeof(ZipEocdBaslik) + e->yorum_uzunluk == boyut) {
            *eocd_ofset = i;
            return e;
        }
        if (i == en_geri) break;
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Kullanim: %s <arsiv.zip>\n", argv[0]);
        return 1;
    }

    size_t boyut = 0;
    uint8_t *veri = dosyayi_yukle(argv[1], &boyut);
    if (!veri) return 1;

    size_t eocd_ofset = 0;
    const ZipEocdBaslik *eocd = eocd_bul(veri, boyut, &eocd_ofset);
    if (!eocd) {
        fprintf(stderr, "[-] Gecerli EOCD (0x06054B50) kaydi bulunamadi.\n");
        free(veri);
        return 1;
    }

    printf("[*] Dosya: %s (%zu bayt) | Kayit: %u | CD Ofset: 0x%08X\n",
           argv[1], boyut, eocd->toplam_kayit, eocd->cd_ofset);

    size_t imlec = eocd->cd_ofset;
    int uyusmazlik_sayisi = 0;

    for (uint16_t k = 0; k < eocd->toplam_kayit; k++) {
        if (imlec + sizeof(ZipMerkeziBaslik) > eocd_ofset) break;
        const ZipMerkeziBaslik *cd = (const ZipMerkeziBaslik *)(veri + imlec);
        if (cd->imza != IMZA_CD) break;

        const char *cd_ad = (const char *)(veri + imlec + sizeof(ZipMerkeziBaslik));
        size_t lfh_pos = cd->lfh_ofset;

        if (lfh_pos + sizeof(ZipYerelBaslik) > eocd->cd_ofset) {
            printf("  [!] Kayit #%u: Gecersiz LFH ofseti 0x%08zX\n", k + 1, lfh_pos);
            uyusmazlik_sayisi++;
        } else {
            const ZipYerelBaslik *lfh = (const ZipYerelBaslik *)(veri + lfh_pos);
            const char *lfh_ad = (const char *)(veri + lfh_pos + sizeof(ZipYerelBaslik));

            int esit = (lfh->imza == IMZA_LFH) &&
                       (cd->ad_uzunluk == lfh->ad_uzunluk) &&
                       (memcmp(cd_ad, lfh_ad, cd->ad_uzunluk) == 0);

            if (!esit) {
                printf("  [!!!] UYUSMAZLIK (Kayit #%u): CD='%.*s' != LFH='%.*s'\n",
                       k + 1, cd->ad_uzunluk, cd_ad, lfh->ad_uzunluk, lfh_ad);
                uyusmazlik_sayisi++;
            } else {
                printf("  [+] TUTARLI (Kayit #%u): '%.*s' (LFH=0x%08zX, CD=0x%08zX)\n",
                       k + 1, cd->ad_uzunluk, cd_ad, lfh_pos, imlec);
            }
        }

        imlec += sizeof(ZipMerkeziBaslik) + cd->ad_uzunluk + cd->ekstra_uzunluk + cd->yorum_uzunluk;
    }

    free(veri);
    return (uyusmazlik_sayisi > 0) ? 2 : 0;
}
