# Makefile — ZIP Parser Differentials & DFIR Analiz Laboratuvarı
# Yazar: expo

CC = gcc
CFLAGS = -O2 -Wall -Wextra -std=c11
PYTHON = python3

all: zip_baslik_okuyucu

zip_baslik_okuyucu: zip_baslik_okuyucu.c
	$(CC) $(CFLAGS) -o zip_baslik_okuyucu zip_baslik_okuyucu.c

test:
	$(PYTHON) zip_test_olusturucu.py test_arsivleri
	$(PYTHON) zip_yapi_inceleyici.py test_arsivleri/senaryo_a_cd_farkli.zip
	$(PYTHON) zip_tutarlilik_tarayici.py test_arsivleri || true

clean:
	rm -rf zip_baslik_okuyucu test_arsivleri
