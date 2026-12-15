# Kasus: WKS-FIN-042 — Dugaan Kompromi Workstation

Kamu adalah analis SOC junior di PT Samudra Finance. Hari ini (11 Maret 2025) EDR
memberikan notifikasi berkategori Medium (kebijakan report-only, tidak ada aksi
otomatis) dari workstation **WKS-FIN-042** milik user **aris.pramudya** (divisi Finance).
Atasanmu meminta kamu merangkai analisa sebelum eskalasi.

Tugas kamu — tuliskan dalam format bebas:
1. Rekonstruksi kronologi kejadian (dengan waktu & artefak pendukung),
2. Daftar indikator/IOC yang kamu temukan,
3. Verdict: apakah workstation ini terindikasi kompromi? seberapa jauh (akun? data? persisten?),
4. Rekomendasi tindakan selanjutnya.
5. Buatkan poster Security Awareness untuk karyawan IT mau pun non-IT agar kejadian yang sama tidak terulang di lingkungan kantor.

Artefak yang tersedia:
- `traffic.pcap` — tangkapan jaringan sepanjang hari kerja (lihat catatan timezone di bawah)
- `inbox_export/` — 4 email yang diterima user beberapa hari terakhir
- `ConsoleHost_history.txt` — riwayat command line user (2 hari terakhir)
- `WKS-FIN-042_20250311_security_sysmon.csv` — ekspor event Security + Sysmon, 11 Maret 2025 (logon s.d. clock-out)
- `browser_history.csv` — riwayat browser hari 10-11 Maret 2025 (ekspor)
- `prefetch_listing.csv` — ekspor Prefetch hari 11 Maret 2025, disederhanakan jadi satu baris per executable
- `downloads_listing.csv` — isi folder Downloads (2 hari terakhir)
- `autoruns_export.csv` — ekspor Autoruns per 11 Maret 2025 (sebelum clock-out)
- `edr_alerts.csv` — log EDR (hari 11 Maret 2025 sampai user clock-out)