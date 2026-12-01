// Logika inti pengujian awal di peramban (tanpa tampilan).
// Dipisah dari uji.js agar bisa diuji juga di luar peramban (Node.js).
//
// Beban kerja sama dengan skrip Python:
//   penghitung per laporan = 5 kategori x U unit + 25 sel matriks risiko + 3 cadangan
//   setiap laporan bernilai 1 pada satu sel kategori x unit dan satu sel matriks risiko

export const ULANG = 30;               // ulangan per alternatif (sesuai S10 di CD-2)
export const SLOT_BIT = 16n;           // lebar slot pengemasan, cukup sampai 65.535 laporan

export function jumlahPenghitung(unit) {
  return 5 * unit + 25 + 3;
}

export function vektorLaporan(unit, acak = Math.random) {
  const v = new Array(jumlahPenghitung(unit)).fill(0);
  v[Math.floor(acak() * 5 * unit)] = 1;              // sel kategori x unit
  v[5 * unit + Math.floor(acak() * 25)] = 1;         // sel matriks risiko
  return v;
}

export function ringkas(waktuMs) {
  const s = [...waktuMs].sort((a, b) => a - b);
  const tengah = s.length / 2;
  const median = s.length % 2 ? s[Math.floor(tengah)] : (s[tengah - 1] + s[tengah]) / 2;
  const p95 = s[Math.min(s.length - 1, Math.ceil(0.95 * s.length) - 1)];
  return { median_ms: +median.toFixed(3), p95_ms: +p95.toFixed(3) };
}

// ------------------------------------------------------------ A1
// Enkripsi kunci publik bawaan peramban (Web Crypto):
// ECDH P-256 dengan kunci sementara, HKDF-SHA-256, lalu AES-GCM 256 bit.

export async function buatKunciPimpinanA1() {
  return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

export function isiLaporanA1(v, unit) {
  const ku = v.indexOf(1);
  const r = v.indexOf(1, 5 * unit) - 5 * unit;
  return new TextEncoder().encode(JSON.stringify({ ku, r }));
}

export async function enkripsiA1(kunciPublikPimpinan, isi) {
  const sementara = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const rahasiaBersama = await crypto.subtle.deriveBits({ name: "ECDH", public: kunciPublikPimpinan }, sementara.privateKey, 256);
  const publikSementara = new Uint8Array(await crypto.subtle.exportKey("raw", sementara.publicKey));
  const bahanKunci = await crypto.subtle.importKey("raw", rahasiaBersama, "HKDF", false, ["deriveKey"]);
  const kunciAes = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: publikSementara },
    bahanKunci, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sandi = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, kunciAes, isi));
  const keluaran = new Uint8Array(publikSementara.length + iv.length + sandi.length);
  keluaran.set(publikSementara, 0);
  keluaran.set(iv, publikSementara.length);
  keluaran.set(sandi, publikSementara.length + iv.length);
  return keluaran;
}

// ------------------------------------------------------------ A2
// Paillier dengan g = n + 1:  c = (1 + n*m) * r^n  mod n^2
// Penghitung dikemas ke dalam satu bilangan (slot 16 bit, model barisan super-increasing).

export function bacaKunciPaillier(nHex) {
  const n = BigInt("0x" + nHex);
  const bit = n.toString(2).length;
  return { n, n2: n * n, nHex, bit, kapasitasSlot: Math.floor((bit - 1) / Number(SLOT_BIT)) };
}

export function modPow(basis, eksponen, modulus) {
  let hasil = 1n;
  basis %= modulus;
  while (eksponen > 0n) {
    if (eksponen & 1n) hasil = (hasil * basis) % modulus;
    basis = (basis * basis) % modulus;
    eksponen >>= 1n;
  }
  return hasil;
}

function acakDiBawahN(kunci) {
  const bita = new Uint8Array(Math.ceil(kunci.bit / 8) + 8);
  crypto.getRandomValues(bita);
  let x = 0n;
  for (const b of bita) x = (x << 8n) | BigInt(b);
  return (x % (kunci.n - 1n)) + 1n;
}

export function enkripsiPaillier(kunci, m) {
  const r = acakDiBawahN(kunci);
  return (((1n + kunci.n * m) % kunci.n2) * modPow(r, kunci.n, kunci.n2)) % kunci.n2;
}

export function kemas(v, kapasitasSlot) {
  const bagian = [];
  for (let awal = 0; awal < v.length; awal += kapasitasSlot) {
    let m = 0n;
    v.slice(awal, awal + kapasitasSlot).forEach((x, i) => {
      if (x) m |= BigInt(x) << (SLOT_BIT * BigInt(i));
    });
    bagian.push(m);
  }
  return bagian;                         // satu bilangan per kelompok slot
}

export function enkripsiA2(kunci, v) {
  return kemas(v, kunci.kapasitasSlot).map((m) => enkripsiPaillier(kunci, m));
}

export function ukuranSandiPaillier(kunci) {
  return Math.ceil(kunci.n2.toString(2).length / 8);
}

// ------------------------------------------------------------ A4
// Berbagi rahasia aditif mod 2^32: bagian 1 acak, bagian 2 = nilai - bagian 1.

export function bagiRahasia(v) {
  const bagian1 = crypto.getRandomValues(new Uint32Array(v.length));
  const bagian2 = new Uint32Array(v.length);
  for (let i = 0; i < v.length; i++) bagian2[i] = (v[i] - bagian1[i]) >>> 0;
  return [bagian1, bagian2];
}
