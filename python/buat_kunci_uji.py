"""
Membuat pasangan kunci Paillier 3072 bit KHUSUS UNTUK PENGUJIAN.

- Kunci publik  -> ../peramban/kunci_publik_uji.json  (dipakai halaman uji peramban)
- Kunci rahasia -> kunci_rahasia_uji.json             (hanya di laptop, tidak di-commit)

Kunci rahasia dipakai verifikasi_peramban.py untuk membuktikan bahwa data yang
dienkripsi di peramban dapat dibuka dengan benar. Jangan pernah memakai kunci ini
untuk data sungguhan.

Cara menjalankan (dari folder python/):
    python buat_kunci_uji.py
"""

import json
from datetime import date
from pathlib import Path

from phe import paillier

BIT_KUNCI = 3072  # setara keamanan 128 bit (NIST SP 800-57 Part 1)

folder = Path(__file__).resolve().parent
pub, priv = paillier.generate_paillier_keypair(n_length=BIT_KUNCI)

publik = {
    "keterangan": "Kunci publik Paillier untuk pengujian awal, bukan untuk data sungguhan",
    "bit": pub.n.bit_length(),
    "dibuat": date.today().isoformat(),
    "n_hex": format(pub.n, "x"),
}
(folder.parent / "peramban" / "kunci_publik_uji.json").write_text(
    json.dumps(publik, indent=2, ensure_ascii=False), encoding="utf-8")

rahasia = {"keterangan": "JANGAN DI-COMMIT. Hanya untuk verifikasi pengujian.",
           "n_hex": publik["n_hex"], "p": str(priv.p), "q": str(priv.q)}
(folder / "kunci_rahasia_uji.json").write_text(
    json.dumps(rahasia, indent=2, ensure_ascii=False), encoding="utf-8")

print(f"Kunci {publik['bit']} bit dibuat.")
print("Publik : peramban/kunci_publik_uji.json")
print("Rahasia: python/kunci_rahasia_uji.json (sudah masuk .gitignore)")
