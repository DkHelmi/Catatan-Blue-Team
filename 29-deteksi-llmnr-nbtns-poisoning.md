# Deteksi dan Mitigasi LLMNR/NBT-NS Poisoning

## Kenapa Ini Penting

Salah satu cara paling umum seorang attacker mendapat pijakan pertama di jaringan Active Directory bukan lewat eksploitasi canggih, melainkan dengan menunggu di tempat yang tepat dan menjawab pertanyaan yang salah alamat. LLMNR dan NBT-NS poisoning memanfaatkan protokol resolusi nama fallback Windows yang menyala secara default di hampir semua lingkungan. Dengan tool seperti Responder atau Inveigh, attacker menangkap hash autentikasi user tanpa mengirim satu paket eksploitasi pun.

Bagi blue team, serangan ini berbahaya justru karena tampak seperti lalu lintas normal dan sering luput dari deteksi. Tulisan ini menjelaskan cara kerjanya, bagaimana mendeteksinya, dan mitigasi yang menutup celah ini sepenuhnya.

---

## Cara Kerja Serangan

LLMNR (Link-Local Multicast Name Resolution, UDP 5355) dan NBT-NS (NetBIOS Name Service, UDP 137) adalah mekanisme resolusi nama yang dipakai Windows ketika DNS gagal menjawab. Misalnya, seorang user salah ketik nama share menjadi `\\fileservr` alih-alih `\\fileserver`. DNS tidak menemukan `fileservr`, jadi Windows menyiarkan pertanyaan ke seluruh segmen jaringan: "siapa yang bernama fileservr?"

Kelemahan desainnya fatal: siapa pun di broadcast domain boleh menjawab. Attacker yang menjalankan Responder akan menjawab "saya fileservr", dan korban dengan patuh mengirim permintaan autentikasi berisi username dan **NetNTLMv2 hash** ke mesin attacker.

Hash itu lalu di-crack offline dengan Hashcat (mode 5600) atau direlay ke host lain (SMB relay, bila SMB signing tidak diwajibkan). Karena NetNTLMv2 tidak bisa dipakai untuk pass-the-hash langsung, jalur utamanya adalah cracking. Password lemah akan tumbang dalam hitungan menit, dan attacker punya kredensial domain valid pertamanya.

---

## Mengapa Sulit Terdeteksi

Yang membuat serangan ini licin: dari sisi jaringan, lalu lintas LLMNR dan NBT-NS adalah hal yang normal terjadi setiap hari. Mesin Windows terus menerus menyiarkan query resolusi nama. Responder dalam mode pasif (Analyze) bahkan bisa hanya mendengarkan tanpa meracuni, memetakan jaringan tanpa meninggalkan jejak aktif sama sekali.

Selain itu, kegagalan autentikasi dari serangan ini tidak selalu menghasilkan event log yang mencolok seperti login gagal biasa. Inilah alasan banyak organisasi tidak sadar protokol ini menjadi pintu masuk selama bertahun-tahun.

---

## Cara Mendeteksi

Beberapa pendekatan deteksi yang realistis:

**Honeypot resolusi nama.** Karena query LLMNR/NBT-NS yang sah biasanya berasal dari salah ketik atau hostname yang benar-benar tidak ada, kirimkan secara berkala query untuk nama host yang tidak pernah ada (misalnya nama acak unik). Di jaringan bersih, tidak akan ada yang menjawab. Jika ada yang merespons, itu adalah responder jahat yang mengaku sebagai host apa pun. Tool seperti Respounder dan beberapa modul deteksi bekerja dengan prinsip ini.

**Monitoring lalu lintas multicast.** Pantau anomali di UDP 5355 dan UDP 137. Satu host yang tiba tiba menjawab banyak query resolusi nama untuk berbagai hostname adalah sinyal kuat.

**Korelasi autentikasi.** Perhatikan pola autentikasi NTLM ke host yang tidak biasa, terutama dari banyak akun ke satu mesin yang baru muncul, yang konsisten dengan relay atau penangkapan kredensial.

---

## Mitigasi: Menutup Celah Sepenuhnya

Berbeda dengan banyak serangan AD, ini bisa dimitigasi sampai tuntas karena protokolnya memang fitur lawas yang umumnya tidak diperlukan. Mengikuti MITRE T1557.001:

**Matikan LLMNR** via Group Policy: Computer Configuration, Administrative Templates, Network, DNS Client, lalu set "Turn OFF Multicast Name Resolution" ke Enabled.

**Matikan NBT-NS** lewat registry dengan mengatur `NetbiosOptions=2` pada setiap adapter, biasanya didistribusikan lewat script startup karena tidak ada GPO langsung untuk ini.

**Wajibkan SMB signing.** Ini menetralkan jalur SMB relay, sehingga meski hash tertangkap, ia tidak bisa direlay ke host lain.

**Segmentasi jaringan.** Membatasi broadcast domain mengurangi jangkauan attacker yang berada di satu segmen.

Sebelum mematikan, lakukan pengujian karena ada aplikasi lawas langka yang masih bergantung pada protokol ini. Tapi di mayoritas lingkungan modern, mematikannya tidak berdampak dan langsung menghapus salah satu jalur foothold paling umum.

---

## Kesalahan Umum

**1. Menganggap query LLMNR/NBT-NS pasti normal.** Sebagian besar memang normal, tapi host yang menjawab banyak nama berbeda adalah responder jahat.

**2. Hanya mengandalkan cracking password kuat sebagai pertahanan.** Password kuat memperlambat, tapi tidak menghentikan penangkapan hash atau relay. Matikan protokolnya.

**3. Mematikan LLMNR tapi lupa NBT-NS.** Keduanya jalur terpisah. Menutup satu saja menyisakan yang lain.

**4. Tidak mewajibkan SMB signing.** Tanpa ini, hash yang tertangkap bisa langsung direlay tanpa perlu cracking.

**5. Tidak menguji sebelum disable.** Aplikasi lawas langka bisa bergantung pada protokol ini. Uji di lingkungan terbatas dulu.

---

## Kartu Referensi Cepat

| Aspek | Detail |
|-------|--------|
| Protokol target | LLMNR (UDP 5355), NBT-NS (UDP 137) |
| Tool serangan | Responder (Linux), Inveigh (Windows) |
| Hasil curian | NetNTLMv2 hash (Hashcat mode 5600) |
| Teknik MITRE | T1557.001 |
| Deteksi | Honeypot nama host palsu, monitor multicast, korelasi NTLM anomali |
| Mitigasi LLMNR | GPO "Turn OFF Multicast Name Resolution" |
| Mitigasi NBT-NS | Registry `NetbiosOptions=2` via startup script |
| Mitigasi relay | Wajibkan SMB signing |

Pegangan akhir: LLMNR/NBT-NS poisoning adalah serangan low effort dengan hasil tinggi yang mengeksploitasi protokol fallback usang. Untungnya ini salah satu dari sedikit jalur AD yang bisa ditutup tuntas. Matikan kedua protokol, wajibkan SMB signing, dan pasang honeypot resolusi nama untuk menangkap responder jahat.

---

## Referensi

- [MITRE ATT&CK: LLMNR/NBT-NS Poisoning and SMB Relay (T1557.001)](https://attack.mitre.org/techniques/T1557/001/)
- [Microsoft: cara menonaktifkan LLMNR](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top)
- [codewatchorg/Respounder: deteksi Responder di jaringan](https://github.com/codewatchorg/Respounder)
- [lgandx/Responder (tool serangan, untuk pemahaman)](https://github.com/lgandx/Responder)
- [SANS: Detecting and Mitigating LLMNR/NBT-NS Poisoning](https://www.sans.org/white-papers/)
