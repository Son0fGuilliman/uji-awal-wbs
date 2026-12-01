import {
  ULANG, jumlahPenghitung, vektorLaporan, ringkas,
  buatKunciPimpinanA1, isiLaporanA1, enkripsiA1,
  bacaKunciPaillier, kemas, enkripsiPaillier, enkripsiA2, ukuranSandiPaillier,
  bagiRahasia,
} from "./inti.js";

const ULANG_SATU_ENKRIPSI = 10;   // untuk perkiraan A2 tanpa pengemasan
const el = (id) => document.getElementById(id);
const jeda = () => new Promise((selesai) => setTimeout(selesai, 0));

let kunci = null;        // kunci publik Paillier uji
let infoKunci = null;
let hasilTerakhir = null;

// ------------------------------------------------------------ persiapan

async function muatKunci() {
  try {
    const respons = await fetch("kunci_publik_uji.json", { cache: "no-store" });
    if (!respons.ok) throw new Error(respons.status);
    infoKunci = await respons.json();
    kunci = bacaKunciPaillier(infoKunci.n_hex);
    el("info-kunci").textContent = `Kunci uji Paillier ${kunci.bit} bit, dibuat ${infoKunci.dibuat}.`;
  } catch {
    el("info-kunci").textContent = "Berkas kunci_publik_uji.json tidak ditemukan. Jalankan python/buat_kunci_uji.py, lalu muat ulang halaman. A2 tidak dapat diuji tanpa kunci ini.";
    el("info-kunci").classList.add("peringatan");
  }
}

function cekWebCrypto() {
  if (!window.isSecureContext || !crypto.subtle) {
    el("info-webcrypto").textContent = "Web Crypto tidak tersedia karena halaman tidak dibuka lewat HTTPS atau localhost. A1 akan dilewati. Buka halaman lewat GitHub Pages atau http://localhost.";
    el("info-webcrypto").classList.add("peringatan");
    return false;
  }
  return true;
}

function perbaruiBeban() {
  const unit = Number(el("unit").value);
  const L = jumlahPenghitung(unit);
  let teks = `${L} penghitung per laporan`;
  if (kunci) {
    const bilangan = Math.ceil(L / kunci.kapasitasSlot);
    teks += `, ${bilangan} bilangan Paillier per laporan (kapasitas ${kunci.kapasitasSlot} slot per bilangan)`;
  }
  el("info-beban").textContent = teks + ".";
}

// ------------------------------------------------------------ pengukuran

function status(teks) {
  el("status").textContent = teks;
}

async function ukur(fungsi, ulang, label) {
  const waktu = [];
  for (let i = 0; i < ulang; i++) {
    status(`${label}: ulangan ${i + 1} dari ${ulang}`);
    await jeda();                                   // beri kesempatan layar diperbarui
    const awal = performance.now();
    await fungsi();
    waktu.push(performance.now() - awal);
  }
  return waktu;
}

function bulatkan(daftar) {
  return daftar.map((x) => +x.toFixed(3));
}

// ------------------------------------------------------------ tampilan hasil

function formatWaktu(ms) {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2).replace(".", ",")} detik`;
  if (ms >= 1) return `${ms.toFixed(1).replace(".", ",")} ms`;
  return `${ms.toFixed(3).replace(".", ",")} ms`;
}

function formatUkuran(bita) {
  return bita >= 1024 ? `${(bita / 1024).toFixed(1).replace(".", ",")} KB` : `${bita} byte`;
}

function tampilkan(kode, data, batasMs, waktuBatang) {
  const blok = el(`hasil-${kode}`);
  if (!data || data.dilewati) {
    blok.querySelector(".angka-median").textContent = "–";
    blok.querySelector(".angka-p95").textContent = "–";
    blok.querySelector(".angka-ukuran").textContent = "–";
    const s = blok.querySelector(".penilaian");
    s.textContent = data ? data.dilewati : "";
    s.className = "penilaian dilewati";
    return;
  }
  blok.querySelector(".angka-median").textContent = formatWaktu(data.median_ms);
  blok.querySelector(".angka-p95").textContent = formatWaktu(data.p95_ms);
  blok.querySelector(".angka-ukuran").textContent = data.ukuran_byte ? formatUkuran(data.ukuran_byte) : "–";
  const lolos = data.p95_ms <= batasMs;
  const s = blok.querySelector(".penilaian");
  s.textContent = lolos
    ? `Memenuhi S10 (persentil ke-95 ≤ ${batasMs / 1000} detik)`
    : `Melewati batas S10 (${batasMs / 1000} detik)`;
  s.className = "penilaian " + (lolos ? "lolos" : "gagal");
  gambarBatang(blok.querySelector(".batang"), waktuBatang, data.p95_ms);
}

function gambarBatang(wadah, waktu, p95) {
  wadah.replaceChildren();
  if (!waktu || !waktu.length) return;
  const maks = Math.max(...waktu);
  for (const w of waktu) {
    const b = document.createElement("span");
    b.style.height = `${Math.max(4, (w / maks) * 100)}%`;
    if (w >= p95) b.className = "lambat";
    b.title = formatWaktu(w);
    wadah.appendChild(b);
  }
  wadah.setAttribute("aria-label",
    `${waktu.length} ulangan, tercepat ${formatWaktu(Math.min(...waktu))}, terlambat ${formatWaktu(maks)}`);
}

// ------------------------------------------------------------ jalankan

async function jalankan() {
  const tombol = el("mulai");
  tombol.disabled = true;
  el("salin").disabled = true;
  el("unduh").disabled = true;

  const unit = Number(el("unit").value);
  const L = jumlahPenghitung(unit);
  const jenis = el("jenis").value;
  const batasMs = jenis === "ponsel" ? 5000 : 3000;

  const hasil = {
    alat: "uji-awal-wbs/peramban",
    perangkat: {
      nama: el("nama-perangkat").value.trim() || "(tidak diisi)",
      jenis,
      userAgent: navigator.userAgent,
      inti_prosesor: navigator.hardwareConcurrency || null,
      memori_gb: navigator.deviceMemory || null,
      layar: `${screen.width}x${screen.height}`,
    },
    waktu_uji: new Date().toISOString(),
    beban: { unit_terkait: unit, penghitung_per_laporan: L, ulangan: ULANG },
  };

  // A1
  if (cekWebCrypto()) {
    const pimpinan = await buatKunciPimpinanA1();
    const contohIsi = isiLaporanA1(vektorLaporan(unit), unit);
    const ukuran = (await enkripsiA1(pimpinan.publicKey, contohIsi)).length;
    const w = await ukur(() => enkripsiA1(pimpinan.publicKey, isiLaporanA1(vektorLaporan(unit), unit)), ULANG, "A1");
    hasil.A1 = { metode: "ECDH P-256 + HKDF-SHA-256 + AES-GCM 256 (Web Crypto)", ...ringkas(w), ukuran_byte: ukuran, ulangan_ms: bulatkan(w) };
    tampilkan("a1", hasil.A1, batasMs, w);
  } else {
    hasil.A1 = { dilewati: "Web Crypto tidak tersedia (bukan HTTPS atau localhost)" };
    tampilkan("a1", hasil.A1, batasMs);
  }

  // A2
  if (kunci) {
    const bilangan = Math.ceil(L / kunci.kapasitasSlot);
    hasil.beban.kapasitas_slot_per_bilangan = kunci.kapasitasSlot;
    hasil.beban.bilangan_paillier_per_laporan = bilangan;
    hasil.kunci = { bit: kunci.bit, dibuat: infoKunci.dibuat };

    const w = await ukur(() => enkripsiA2(kunci, vektorLaporan(unit)), ULANG, "A2");
    hasil.A2 = { metode: `Paillier ${kunci.bit} bit, penghitung dikemas`, ...ringkas(w),
                 ukuran_byte: bilangan * ukuranSandiPaillier(kunci), ulangan_ms: bulatkan(w) };
    tampilkan("a2", hasil.A2, batasMs, w);

    const satu = await ukur(() => enkripsiPaillier(kunci, 1n), ULANG_SATU_ENKRIPSI, "A2 tanpa kemas");
    const r = ringkas(satu);
    hasil.A2_tanpa_kemas = {
      metode: "perkiraan: waktu satu enkripsi dikali jumlah penghitung",
      median_ms: +(r.median_ms * L).toFixed(1), p95_ms: +(r.p95_ms * L).toFixed(1),
      ukuran_byte: L * ukuranSandiPaillier(kunci), ulangan_satu_enkripsi_ms: bulatkan(satu),
    };
    tampilkan("a2k", hasil.A2_tanpa_kemas, batasMs, satu.map((x) => x * L));

    // contoh untuk diverifikasi dengan python/verifikasi_peramban.py
    const m = kemas(vektorLaporan(unit), kunci.kapasitasSlot);
    hasil.contoh_verifikasi = {
      n_hex: kunci.nHex,
      m_hex: m.map((x) => x.toString(16)),
      c_hex: m.map((x) => enkripsiPaillier(kunci, x).toString(16)),
    };
  } else {
    hasil.A2 = { dilewati: "kunci_publik_uji.json tidak ditemukan" };
    tampilkan("a2", hasil.A2, batasMs);
    tampilkan("a2k", hasil.A2, batasMs);
  }

  // A4
  const w4 = await ukur(() => bagiRahasia(vektorLaporan(unit)), ULANG, "A4");
  hasil.A4 = { metode: "berbagi rahasia aditif mod 2^32, dua bagian", ...ringkas(w4), ukuran_byte: 2 * 4 * L, ulangan_ms: bulatkan(w4) };
  tampilkan("a4", hasil.A4, batasMs, w4);

  hasil.A3 = { catatan: "tidak diuji di peramban; lihat hasil skrip Python" };

  hasilTerakhir = hasil;
  el("json").value = JSON.stringify(hasil, null, 2);
  el("salin").disabled = false;
  el("unduh").disabled = false;
  status("Selesai. Unduh atau salin hasilnya, lalu simpan di folder peramban/hasil.");
  tombol.disabled = false;
  tombol.textContent = "Ulangi uji";
}

// ------------------------------------------------------------ simpan hasil

function namaBerkas() {
  const nama = (hasilTerakhir.perangkat.nama || "perangkat").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  return `hasil_${nama || "perangkat"}_${hasilTerakhir.waktu_uji.slice(0, 10)}.json`;
}

el("unduh").addEventListener("click", () => {
  const berkas = new Blob([el("json").value], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(berkas);
  a.download = namaBerkas();
  a.click();
  URL.revokeObjectURL(a.href);
});

el("salin").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(el("json").value);
    el("info-salin").textContent = "Hasil tersalin.";
  } catch {
    el("json").focus();
    el("json").select();
    el("info-salin").textContent = "Teks sudah terpilih. Salin secara manual.";
  }
});

el("unit").addEventListener("change", perbaruiBeban);
el("mulai").addEventListener("click", jalankan);

cekWebCrypto();
await muatKunci();
perbaruiBeban();
