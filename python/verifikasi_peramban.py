"""
Memverifikasi bahwa enkripsi Paillier di peramban benar.

Halaman uji menyimpan satu contoh laporan (nilai terkemas m) beserta hasil
enkripsinya (c). Skrip ini membuka c dengan kunci rahasia uji, lalu mencocokkannya
dengan m. Jika cocok, implementasi Paillier di peramban terbukti benar.

Cara menjalankan (dari folder python/):
    python verifikasi_peramban.py ../peramban/hasil/hasil_laptop.json
"""

import json
import sys
from pathlib import Path

from phe import paillier

if len(sys.argv) != 2:
    sys.exit("Pemakaian: python verifikasi_peramban.py <berkas hasil JSON dari halaman uji>")

folder = Path(__file__).resolve().parent
kunci = json.loads((folder / "kunci_rahasia_uji.json").read_text(encoding="utf-8"))
hasil = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
contoh = hasil["contoh_verifikasi"]

if contoh["n_hex"] != kunci["n_hex"]:
    sys.exit("Kunci berbeda: hasil ini dibuat dengan kunci publik lain.")

n = int(kunci["n_hex"], 16)
pub = paillier.PaillierPublicKey(n)
priv = paillier.PaillierPrivateKey(pub, int(kunci["p"]), int(kunci["q"]))

semua_cocok = True
for i, (m_hex, c_hex) in enumerate(zip(contoh["m_hex"], contoh["c_hex"]), start=1):
    cocok = priv.raw_decrypt(int(c_hex, 16)) == int(m_hex, 16)
    semua_cocok &= cocok
    print(f"Bilangan terenkripsi {i}: {'cocok' if cocok else 'TIDAK cocok'}")

print("Hasil: enkripsi di peramban BENAR." if semua_cocok else "Hasil: ada yang TIDAK cocok.")
sys.exit(0 if semua_cocok else 1)
