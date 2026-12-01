"""
Pengujian awal CD 3-1: membandingkan empat mekanisme penyusunan rekap.

A1  Enkripsi sisi klien (sealed box X25519), rekap dihitung di perangkat pimpinan
A2  HE aditif Paillier 3072 bit (kira-kira 128 bit keamanan), penghitung dikemas
A3  HE berbasis kisi BFV (TenSEAL, N = 8192), penghitung dalam satu vektor
A4  Berbagi rahasia aditif pada dua server (mod 2^32)

Beban kerja yang sama untuk semua alternatif:
- Satu laporan diwakili vektor 128 penghitung:
  100 sel kategori x unit terkait (5 kategori x 20 unit, asumsi) + 25 sel matriks risiko + 3 cadangan.
  Setiap laporan bernilai 1 pada satu sel kategori x unit dan satu sel matriks risiko.
- Waktu enkripsi per laporan diukur 30 kali (sesuai S10), dilaporkan median dan persentil ke-95.
- Waktu menyusun rekap diukur pada 75, 750, dan 7.500 laporan (acuan, 10x, 100x; sesuai S9).
- Hasil rekap setiap alternatif dicocokkan dengan hitungan biasa (sesuai S7).

Catatan metode: untuk A2 dan A3, penyusunan rekap memakai 200 data terenkripsi berbeda
yang dipakai bergiliran. Biaya penjumlahan tidak bergantung pada isi data, jadi waktunya
tetap mewakili, dan hitungan acuannya disesuaikan dengan giliran yang sama.

Cara menjalankan:
    python -m pip install phe gmpy2 pynacl tenseal numpy
    python uji_awal_cd31.py            # uji lengkap
    python uji_awal_cd31.py --cepat    # uji singkat (sampai 750 laporan)
"""

import argparse
import json
import os
import platform
import random
import statistics
import time

import numpy as np

L = 128            # jumlah penghitung per laporan
SLOT_BIT = 16      # lebar slot pengemasan Paillier (cukup sampai 65.535 laporan)
ULANG_ENKRIPSI = 30
DISTINCT = 200     # data terenkripsi berbeda yang dipakai bergiliran (A2, A3)


def vektor_laporan(rng):
    v = [0] * L
    v[rng.randrange(0, 100)] = 1          # sel kategori x unit
    v[100 + rng.randrange(0, 25)] = 1     # sel matriks risiko
    return v


def ringkas(waktu):
    w = sorted(waktu)
    return {
        "median_ms": round(statistics.median(w) * 1000, 3),
        "p95_ms": round(float(np.percentile(w, 95)) * 1000, 3),
    }


def ukur(fungsi, ulang):
    hasil = []
    for _ in range(ulang):
        t0 = time.perf_counter()
        fungsi()
        hasil.append(time.perf_counter() - t0)
    return hasil


# ---------------------------------------------------------------- A1
def uji_a1(daftar_n, rng):
    from nacl.public import PrivateKey, SealedBox

    kunci = PrivateKey.generate()
    kotak_kirim = SealedBox(kunci.public_key)
    kotak_buka = SealedBox(kunci)

    def isi():
        v = vektor_laporan(rng)
        sel_ku = v.index(1)
        sel_r = v.index(1, 100) - 100
        return json.dumps({"ku": sel_ku, "r": sel_r}).encode(), v

    contoh, _ = isi()
    enkripsi = ukur(lambda: kotak_kirim.encrypt(contoh), ULANG_ENKRIPSI)
    ukuran = len(kotak_kirim.encrypt(contoh))

    rekap = {}
    for n in daftar_n:
        data, acuan = [], np.zeros(L, dtype=np.int64)
        for _ in range(n):
            b, v = isi()
            data.append(kotak_kirim.encrypt(b))
            acuan += np.array(v)
        t0 = time.perf_counter()
        hasil = np.zeros(L, dtype=np.int64)
        for c in data:
            d = json.loads(kotak_buka.decrypt(c))
            hasil[d["ku"]] += 1
            hasil[100 + d["r"]] += 1
        dt = time.perf_counter() - t0
        rekap[n] = {"detik": round(dt, 4), "cocok": bool((hasil == acuan).all())}
    return {"enkripsi": ringkas(enkripsi), "ukuran_byte": ukuran, "rekap": rekap,
            "catatan": "rekap dihitung di perangkat pimpinan setelah membuka semua laporan"}


# ---------------------------------------------------------------- A2
def uji_a2(daftar_n, rng, bit_kunci=3072):
    from phe import paillier

    t0 = time.perf_counter()
    pub, priv = paillier.generate_paillier_keypair(n_length=bit_kunci)
    waktu_kunci = time.perf_counter() - t0
    nsq = pub.nsquare

    def kemas(v):
        m = 0
        for i, x in enumerate(v):
            m |= x << (SLOT_BIT * i)
        return m

    def bongkar(m):
        mask = (1 << SLOT_BIT) - 1
        return np.array([(m >> (SLOT_BIT * i)) & mask for i in range(L)], dtype=np.int64)

    contoh = kemas(vektor_laporan(rng))
    enkripsi = ukur(lambda: pub.raw_encrypt(contoh), ULANG_ENKRIPSI)
    ukuran = (nsq.bit_length() + 7) // 8

    vektor = [vektor_laporan(rng) for _ in range(DISTINCT)]
    sandi = [pub.raw_encrypt(kemas(v)) for v in vektor]

    rekap = {}
    for n in daftar_n:
        acuan = np.zeros(L, dtype=np.int64)
        for i in range(n):
            acuan += np.array(vektor[i % DISTINCT])
        t0 = time.perf_counter()
        total = 1
        for i in range(n):
            total = (total * sandi[i % DISTINCT]) % nsq   # penjumlahan homomorfik
        t_jumlah = time.perf_counter() - t0
        t1 = time.perf_counter()
        hasil = bongkar(priv.raw_decrypt(total))
        t_buka = time.perf_counter() - t1
        rekap[n] = {"detik": round(t_jumlah + t_buka, 4),
                    "detik_penjumlahan_server": round(t_jumlah, 4),
                    "detik_dekripsi_pimpinan": round(t_buka, 4),
                    "cocok": bool((hasil == acuan).all())}

    # perbandingan: tanpa pengemasan, 128 kali enkripsi per laporan
    satu = ukur(lambda: pub.raw_encrypt(1), 10)
    tanpa_kemas_ms = round(statistics.median(satu) * 1000 * L, 1)
    return {"bit_kunci": bit_kunci, "waktu_buat_kunci_detik": round(waktu_kunci, 2),
            "enkripsi": ringkas(enkripsi), "ukuran_byte": ukuran, "rekap": rekap,
            "enkripsi_tanpa_kemas_ms": tanpa_kemas_ms}


# ---------------------------------------------------------------- A3
def uji_a3(daftar_n, rng):
    import tenseal as ts

    ctx = ts.context(ts.SCHEME_TYPE.BFV, poly_modulus_degree=8192, plain_modulus=1032193)
    ctx_publik = ctx.copy()
    ctx_publik.make_context_public()          # pelapor hanya memegang kunci publik

    contoh = vektor_laporan(rng)
    enkripsi = ukur(lambda: ts.bfv_vector(ctx_publik, contoh), ULANG_ENKRIPSI)
    ukuran = len(ts.bfv_vector(ctx_publik, contoh).serialize())

    vektor = [vektor_laporan(rng) for _ in range(DISTINCT)]
    sandi = [ts.bfv_vector(ctx, v) for v in vektor]

    rekap = {}
    for n in daftar_n:
        acuan = np.zeros(L, dtype=np.int64)
        for i in range(n):
            acuan += np.array(vektor[i % DISTINCT])
        t0 = time.perf_counter()
        total = sandi[0].copy()
        for i in range(1, n):
            total += sandi[i % DISTINCT]
        t_jumlah = time.perf_counter() - t0
        t1 = time.perf_counter()
        hasil = np.array(total.decrypt(), dtype=np.int64)
        t_buka = time.perf_counter() - t1
        rekap[n] = {"detik": round(t_jumlah + t_buka, 4),
                    "detik_penjumlahan_server": round(t_jumlah, 4),
                    "detik_dekripsi_pimpinan": round(t_buka, 4),
                    "cocok": bool((hasil == acuan).all())}
    return {"parameter": "BFV, N = 8192, t = 1032193", "enkripsi": ringkas(enkripsi),
            "ukuran_byte": ukuran, "rekap": rekap}


# ---------------------------------------------------------------- A4
def uji_a4(daftar_n, rng):
    def bagi(v):
        r = np.frombuffer(os.urandom(4 * L), dtype=np.uint32)
        return r, (np.array(v, dtype=np.uint32) - r)          # mod 2^32 otomatis

    contoh = vektor_laporan(rng)
    enkripsi = ukur(lambda: bagi(contoh), ULANG_ENKRIPSI)

    rekap = {}
    for n in daftar_n:
        s1, s2, acuan = [], [], np.zeros(L, dtype=np.int64)
        for _ in range(n):
            v = vektor_laporan(rng)
            a, b = bagi(v)
            s1.append(a)
            s2.append(b)
            acuan += np.array(v)
        t0 = time.perf_counter()
        j1 = np.zeros(L, dtype=np.uint32)
        for a in s1:
            j1 += a                                         # server 1
        j2 = np.zeros(L, dtype=np.uint32)
        for b in s2:
            j2 += b                                         # server 2
        hasil = (j1 + j2).astype(np.int64)                  # penggabungan
        dt = time.perf_counter() - t0
        rekap[n] = {"detik": round(dt, 4), "cocok": bool((hasil == acuan).all())}
    return {"enkripsi": ringkas(enkripsi), "ukuran_byte": 2 * 4 * L, "rekap": rekap,
            "catatan": "dua bagian untuk dua server; aman selama kedua server tidak bekerja sama"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cepat", action="store_true", help="hanya sampai 750 laporan")
    p.add_argument("--keluaran", default="hasil_uji_awal.json")
    a = p.parse_args()
    daftar_n = [75, 750] if a.cepat else [75, 750, 7500]
    rng = random.Random(2026)

    hasil = {"mesin": {"sistem": platform.platform(), "prosesor": platform.processor() or platform.machine(),
                       "python": platform.python_version()},
             "beban": {"penghitung_per_laporan": L, "jumlah_laporan": daftar_n}}
    pustaka = {"A1": "pynacl", "A2": "phe gmpy2", "A3": "tenseal", "A4": "numpy"}
    for nama, fungsi in [("A1", uji_a1), ("A2", uji_a2), ("A3", uji_a3), ("A4", uji_a4)]:
        print(f"Menguji {nama} ...", flush=True)
        try:
            hasil[nama] = fungsi(daftar_n, rng)
        except ImportError as e:
            pesan = (f"{nama} dilewati: modul '{e.name}' belum terpasang. "
                     f"Jalankan: python -m pip install {pustaka[nama]}")
            print(pesan, flush=True)
            hasil[nama] = {"dilewati": pesan}
            continue
        print(json.dumps(hasil[nama], indent=1, ensure_ascii=False), flush=True)

    with open(a.keluaran, "w", encoding="utf-8") as f:
        json.dump(hasil, f, indent=2, ensure_ascii=False)
    print(f"\nHasil disimpan di {a.keluaran}")


if __name__ == "__main__":
    main()
