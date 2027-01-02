# Deteksi Password Spraying di Active Directory

## Kenapa Ini Penting

Brute force klasik mencoba banyak password ke satu akun dan cepat memicu lockout serta alarm. Password spraying membalik logikanya: mencoba satu password lemah ke banyak akun sekaligus. Dengan menyebar percobaan secara tipis, attacker menghindari penguncian akun dan terbang di bawah radar deteksi yang hanya mengawasi kegagalan login beruntun pada satu user.

Serangan ini efektif karena di organisasi mana pun, dengan cukup banyak akun, hampir selalu ada segelintir yang memakai password lemah seperti `Welcome1`, `Winter2022`, atau variasi nama bulan dan tahun. Bagi blue team, mendeteksinya menuntut perubahan cara pandang: dari "satu akun banyak gagal" menjadi "banyak akun, satu pola". Tulisan ini membahas cara serangan itu dilakukan agar tetap stealthy, dan cara mendeteksi serta memitigasinya.

---

## Cara Kerja dan Mengapa Stealthy

Kunci keberhasilan spraying adalah **tidak mengunci akun**. Attacker yang cermat mengambil password policy domain terlebih dahulu untuk tahu batas amannya. Informasi ini bisa diambil bahkan tanpa kredensial penuh, lewat SMB null session atau LDAP anonymous bind, dengan tool seperti `enum4linux -P`, `rpcclient` lalu `getdompwinfo`, atau `crackmapexec smb <DC> --pass-pol`.

Dua angka yang dicari attacker: **lockout threshold** (berapa kali gagal sebelum terkunci, misalnya 5) dan **lockout duration** (berapa lama terkunci, misalnya 30 menit). Dengan itu, attacker menahan diri pada 2 sampai 3 percobaan tiap lebih dari durasi lockout, sehingga counter kegagalan ter-reset sebelum batas tercapai. Spraying yang sabar bisa berlangsung berhari-hari.

Tool yang dipakai antara lain `kerbrute passwordspray`, `crackmapexec smb` dengan list user, dan `Invoke-DomainPasswordSpray` di Windows. Yang terakhir bahkan otomatis mengambil user list dari domain, membaca password policy, dan melewati akun yang mendekati lockout, membuat serangan makin aman bagi penyerang.

---

## Event Log yang Menjadi Sinyal

Inilah inti deteksi. Setiap percobaan login gagal meninggalkan jejak, dan polanya berbeda dari kegagalan normal.

**Event ID 4625 (An account failed to log on).** Ini event kegagalan logon di host. Saat spraying, yang terlihat bukan banyak 4625 pada satu akun, melainkan **satu atau dua 4625 yang tersebar di banyak akun berbeda dalam jendela waktu berdekatan**, sering dari satu source workstation atau IP yang sama. Perhatikan field Logon Type dan Source Network Address.

**Event ID 4768 dan 4771 (Kerberos).** Bila spraying lewat Kerberos pre-authentication, kegagalan muncul sebagai Event 4771 (Kerberos pre-authentication failed) dengan failure code `0x18` (password salah). Sama seperti 4625, polanya adalah penyebaran lintas banyak akun dari satu sumber.

**Event ID 4740 (account lockout).** Bila spraying terlalu agresif, lonjakan lockout di banyak akun adalah alarm keras. Tapi attacker yang cermat justru menghindari ini, jadi jangan hanya mengandalkan 4740.

Logika deteksi yang tepat: agregasi per **source** dan per **jendela waktu**, bukan per akun. Satu source yang menghasilkan kegagalan 4625/4771 terhadap banyak akun unik dalam waktu singkat adalah tanda spraying yang jauh lebih andal daripada menghitung kegagalan per user.

---

## Membangun Deteksi di SIEM

Pseudo-logika aturan deteksi yang bisa diterapkan di Splunk, Sentinel, atau ELK:

- Kumpulkan Event 4625 dan 4771 dalam jendela bergulir (misalnya 10 sampai 30 menit).
- Kelompokkan per Source Network Address atau source workstation.
- Hitung jumlah **akun target unik** yang gagal dari sumber itu.
- Picu alert bila jumlah akun unik melampaui ambang (misalnya 10 akun berbeda gagal dari satu sumber dalam jendela waktu).

Tambahkan konteks untuk mengurangi false positive: kecualikan service account yang memang sering gagal karena password kedaluwarsa, dan perhatikan apakah sumber adalah host yang sah. Sinyal yang lebih kuat lagi adalah kombinasi spraying yang diikuti **satu keberhasilan** (Event 4624) dari sumber yang sama, yang menandakan attacker baru saja menemukan password yang berfungsi.

---

## Mitigasi

Beberapa lapis pertahanan:

- **Password policy yang melarang kata umum.** Banyak spraying sukses karena `Welcome1` atau nama bulan lolos kebijakan. Pakai filter kata umum (custom password filter atau Azure AD Password Protection).
- **Multi-factor authentication.** Bahkan jika password benar, MFA menghentikan login. Ini mitigasi paling kuat untuk akses yang menghadap eksternal.
- **Smart lockout.** Mekanisme yang membedakan percobaan dari lokasi atau pola mencurigakan, mengunci lebih cepat untuk sumber jahat tanpa mengganggu user sah.
- **Monitor portal eksternal.** Citrix, OWA, RDS, VPN, dan O365 yang memakai autentikasi AD adalah target spraying favorit dari luar. Pastikan kegagalan di sana juga terkumpul dan dikorelasikan.

---

## Kesalahan Umum

**1. Hanya mengawasi kegagalan beruntun per akun.** Spraying sengaja menyebar tipis. Deteksi harus mengagregasi per sumber dan jendela waktu, bukan per user.

**2. Mengandalkan lockout sebagai alarm utama.** Attacker yang cermat justru menghindari lockout. Event 4740 hanya menangkap yang ceroboh.

**3. Mengabaikan jalur Kerberos.** Spraying lewat pre-authentication muncul sebagai 4771, bukan 4625. Awasi keduanya.

**4. Lupa portal eksternal.** OWA, VPN, dan O365 sering disprai dari internet. Kegagalan di sana harus ikut dipantau.

**5. Membiarkan password lemah lolos policy.** Filter kata umum dan MFA jauh lebih efektif daripada sekadar mendeteksi setelah serangan berjalan.

---

## Kartu Referensi Cepat

| Aspek | Detail |
|-------|--------|
| Pola serangan | Satu password ke banyak akun, menghindari lockout |
| Event kunci | 4625 (logon gagal), 4771 (Kerberos preauth gagal, code 0x18) |
| Event pendukung | 4768, 4740 (lockout), 4624 (sukses setelah spray) |
| Logika deteksi | Agregasi per source + jendela waktu, hitung akun unik |
| Sinyal terkuat | Banyak akun gagal lalu satu sukses dari sumber sama |
| Mitigasi | MFA, filter kata umum, smart lockout, monitor portal eksternal |

Pegangan akhir: password spraying mengalahkan deteksi yang berpikir "per akun". Balik cara pandang ke "per sumber, per waktu": satu host yang menyentuh banyak akun dengan kegagalan terdistribusi adalah tanda paling jujur. Lalu tutup akarnya dengan MFA dan larangan password umum.

---

## Referensi

- [MITRE ATT&CK: Password Spraying (T1110.003)](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Audit logon events (Event 4625, 4771)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft: Azure AD Password Protection](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-password-ban-bad)
- [Splunk Security Content: detection password spraying](https://research.splunk.com/)
- [CISA: Guidance on password spraying attacks](https://www.cisa.gov/)
