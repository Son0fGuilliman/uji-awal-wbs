# Uji Awal WBS (CD 3-1)

Repositori ini berisi pengujian awal untuk dokumen CD 3-1 proyek *Whistleblowing System* (WBS) yang menjaga kerahasiaan laporan. Pengujian membandingkan empat alternatif cara menyusun rekap tanpa membuka isi laporan:

| Kode | Alternatif |
|---|---|
| A1 | Enkripsi kunci publik biasa, rekap dihitung di perangkat pimpinan |
| A2 | Enkripsi homomorfik aditif (Paillier 3072 bit), penghitung dikemas |
| A3 | Enkripsi homomorfik berbasis kisi (BFV, N = 8192) |
| A4 | Berbagi rahasia aditif pada dua server |

## Struktur

```
python/
  uji_awal_cd31.py         uji keempat alternatif (enkripsi, rekap 75/750/7.500 laporan, ukuran data)
  buat_kunci_uji.py        membuat kunci Paillier khusus pengujian
  verifikasi_peramban.py   membuktikan enkripsi Paillier di peramban dapat dibuka dengan benar
  hasil/                   hasil JSON dari skrip Python
peramban/
  index.html, uji.js       halaman uji waktu enkripsi di perangkat pelapor (S10)
  inti.js                  logika pengukuran (tanpa tampilan)
  kunci_publik_uji.json    kunci publik uji (dibuat oleh buat_kunci_uji.py)
  hasil/                   hasil JSON dari halaman uji
```

## Prasyarat

- Python 3.10 sampai 3.12
- `python -m pip install phe gmpy2 pynacl tenseal numpy`
- Peramban modern (Chrome, Edge, Firefox, atau Safari versi terbaru)

## Cara menjalankan

**1. Buat kunci uji** (sekali saja, dari folder `python/`):

```
python buat_kunci_uji.py
```

Kunci publik tersimpan di `peramban/kunci_publik_uji.json` dan **boleh** di-commit. Kunci rahasia tersimpan di `python/kunci_rahasia_uji.json` dan **tidak boleh** di-commit (sudah tercantum di `.gitignore`).

**2. Uji Python** (dari folder `python/`):

```
python uji_awal_cd31.py --keluaran hasil/hasil_python_<perangkat>.json
```

**3. Uji peramban di laptop** (dari folder `peramban/`):

```
python -m http.server 8000
```

Buka `http://localhost:8000`, isi nama perangkat, pilih jenis perangkat, lalu tekan **Mulai uji**. Halaman harus dibuka lewat `localhost` atau HTTPS, karena Web Crypto tidak tersedia pada alamat lain.

**4. Uji peramban di ponsel** lewat GitHub Pages: di repositori GitHub, buka *Settings → Pages*, pilih *Deploy from a branch*, cabang `main`, folder `/ (root)`. Setelah aktif, buka `https://<nama-pengguna>.github.io/<nama-repositori>/peramban/` di ponsel.

**5. Simpan dan verifikasi hasil.** Tekan **Unduh hasil**, simpan berkasnya di `peramban/hasil/`, lalu dari folder `python/`:

```
python verifikasi_peramban.py ../peramban/hasil/<berkas>.json
```

## Catatan metode

- **Beban kerja:** satu laporan diwakili 5 kategori × U unit terkait + 25 sel matriks risiko + 3 cadangan penghitung (128 penghitung untuk U = 20). Setiap laporan bernilai 1 pada satu sel kategori × unit dan satu sel matriks risiko.
- **Pengukuran waktu enkripsi:** 30 ulangan, dilaporkan median dan persentil ke-95, sesuai spesifikasi S10 pada CD-2.
- **Rekap:** diuji pada 75, 750, dan 7.500 laporan (acuan, 10 kali, 100 kali), sesuai S9. Hasil setiap alternatif dicocokkan dengan hitungan biasa (S7).
- **Pengemasan Paillier:** penghitung dikemas dalam slot 16 bit pada satu bilangan, mengikuti teknik barisan *super-increasing* (Lu dkk., 2012). Satu bilangan 3072 bit memuat 191 slot.
- **A1 di peramban** memakai Web Crypto bawaan peramban (ECDH P-256, HKDF-SHA-256, AES-GCM 256 bit). **A1 di Python** memakai *sealed box* libsodium (X25519). Keduanya setara keamanan 128 bit.

## Keterbatasan

- Yang diuji hanya mekanisme inti tiap alternatif, bukan sistem utuh (belum ada antarmuka formulir, basis data, dan jaringan).
- A3 hanya diuji di Python, karena pustaka BFV untuk peramban berukuran sangat besar.
- Kunci di repositori ini hanya untuk pengujian dan tidak boleh dipakai untuk data sungguhan.

## Rujukan utama

- P. Paillier, “Public-key cryptosystems based on composite degree residuosity classes,” EUROCRYPT 1999.
- R. Lu, X. Liang, X. Li, X. Lin, dan X. Shen, “EPPA: An efficient and privacy-preserving aggregation scheme for secure smart grid communications,” *IEEE Trans. Parallel Distrib. Syst.*, vol. 23, no. 9, 2012, doi: 10.1109/TPDS.2012.86.
- H. Corrigan-Gibbs dan D. Boneh, “Prio: Private, robust, and scalable computation of aggregate statistics,” NSDI 2017.
- A. Benaissa dkk., “TenSEAL: A library for encrypted tensor operations using homomorphic encryption,” ICLR 2021 Workshop DPML.
- E. Barker, “Recommendation for key management: Part 1 – General,” NIST SP 800-57 Part 1 Rev. 5, 2020.
