# Sistem Autentikasi SHA-256 + Salt — Flask & MySQL
**"Implementasi Sistem Autentikasi Menggunakan Fungsi Hash Satu Arah SHA-256  
dengan Teknik Salt Berbasis Flask dan MySQL"**

---

## 📁 Struktur Folder

```
flask_auth_app/
├── app.py                  ← Aplikasi utama Flask
├── requirements.txt        ← Dependensi Python
├── .env                    ← Konfigurasi environment (JANGAN di-commit)
├── database.sql            ← Query SQL lengkap
├── static/
│   ├── css/
│   │   └── main.css        ← Stylesheet utama
│   └── js/
│       └── main.js         ← JavaScript utama
└── templates/
    ├── base.html           ← Layout utama (sidebar + topbar)
    ├── login.html          ← Halaman login
    ├── register.html       ← Halaman registrasi
    ├── verify_otp.html     ← Halaman verifikasi OTP
    ├── dashboard_owner.html← Dashboard Owner
    ├── dashboard_member.html← Dashboard Member
    ├── member_list.html    ← Daftar & kelola anggota (Owner)
    ├── audit_log.html      ← Log aktivitas sistem (Owner)
    ├── profile.html        ← Halaman profil
    └── email_otp.html      ← Template email OTP
```

---

## 🚀 Cara Menjalankan

### 1. Persiapan XAMPP
```
1. Buka XAMPP Control Panel
2. Start Apache dan MySQL
3. Buka browser → http://localhost/phpmyadmin
4. Import file database.sql  (atau jalankan query-nya manual)
```

### 2. Persiapan Python (Virtual Environment)
```bash
# Buka terminal di folder flask_auth_app
python -m venv venv

# Aktifkan venv:
# Windows:
venv\Scripts\activate
# Mac/Linux:
source venv/bin/activate

# Install dependensi:
pip install -r requirements.txt
```

### 3. Konfigurasi .env
Edit file `.env` sesuai konfigurasi Anda:
```env
SECRET_KEY=isi_dengan_string_acak_panjang
MYSQL_HOST=localhost
MYSQL_USER=root
MYSQL_PASSWORD=           ← kosong untuk XAMPP default
MYSQL_DB=auth_sha256

# Gmail SMTP (aktifkan 2FA lalu buat App Password):
MAIL_USERNAME=email@gmail.com
MAIL_PASSWORD=xxxx_xxxx_xxxx_xxxx   ← Google App Password
MAIL_DEFAULT_SENDER=email@gmail.com
```

### 4. Jalankan Aplikasi
```bash
python app.py
```
Buka browser → **http://127.0.0.1:5000**

---

## 🔐 Implementasi SHA-256 + Salt

### Konsep
Password **tidak pernah** disimpan dalam bentuk plaintext.

```
SALT     = secrets.token_hex(32)          # 64 karakter hex, unik per user
COMBINED = password + salt
HASH     = SHA-256(COMBINED)              # 64 karakter hex
```

### Saat Registrasi
```python
salt          = generate_salt()           # secrets.token_hex(32)
password_hash = hash_password(pw, salt)   # SHA-256(pw+salt)
# Simpan: password_hash + salt ke database
```

### Saat Login
```python
# Ambil salt dari DB berdasarkan email
input_hash = hash_password(input_pw, db_salt)
if input_hash == db_stored_hash:
    # LOGIN BERHASIL
```

### Mengapa Salt?
- Mencegah **Rainbow Table Attack**  
- Dua user dengan password sama → hash **berbeda** (karena salt berbeda)  
- Setiap salt unik secara kriptografis (CSPRNG)

---

## 📱 Alur OTP

```
Login Berhasil
     ↓
Generate OTP 6 digit (random.randint)
     ↓
Simpan ke tabel otp_akses (is_used=0)
     ↓
Kirim via Flask-Mail ke email user
     ↓
User input OTP di form verify_otp
     ↓
Cek: belum dipakai? belum 5 menit?
     ↓ Ya
Tandai is_used=1, generate username
     ↓
Session penuh → Dashboard
```

---

## 🔒 Login Protection

| Kondisi | Aksi |
|---------|------|
| Gagal 1-2x | Tampilkan sisa percobaan |
| Gagal 3x | Lock 15 menit (`lock_until = now + 15min`) |
| Saat locked | Tampilkan sisa menit |
| Login berhasil | `failed_attempts = 0`, `lock_until = NULL` |

---

## 👥 Konsep Owner & Member

| | Owner | Member |
|--|-------|--------|
| Registrasi | Pengguna pertama | Pengguna ke-2 dst |
| Status awal | `approved` | `pending` |
| Login langsung | ✅ | ❌ (butuh approval) |
| Approve member | ✅ | ❌ |
| Lihat audit log | ✅ | ❌ |

---

## 🏷️ Format Username Otomatis

```
Format : [TAHUN][NOMORURUT_4DIGIT]
Contoh : 20260001, 20260002, 20270001
```

Username dibuat **setelah**:  
1. Owner menyetujui akun → status `approved`  
2. Member berhasil verifikasi OTP

---

## 📊 Tabel Database

### users
| Kolom | Tipe | Keterangan |
|-------|------|------------|
| id | INT UNSIGNED | PK Auto Increment |
| username | VARCHAR(20) | NULL sampai OTP verified |
| full_name | VARCHAR(100) | Nama lengkap |
| email | VARCHAR(150) | UNIQUE |
| phone | VARCHAR(20) | Nomor telepon |
| address | TEXT | Alamat |
| password_hash | VARCHAR(64) | SHA-256 hex |
| salt | VARCHAR(64) | secrets.token_hex(32) |
| role | ENUM | owner / member |
| status | ENUM | pending/approved/rejected/revoked |
| failed_attempts | TINYINT | Hitungan gagal login |
| lock_until | DATETIME | Waktu unlock |

### otp_akses
| Kolom | Tipe | Keterangan |
|-------|------|------------|
| id | INT UNSIGNED | PK |
| user_id | INT UNSIGNED | FK → users.id |
| otp_code | CHAR(6) | 6 digit OTP |
| is_used | TINYINT(1) | 0=belum, 1=sudah |
| created_at | DATETIME | Waktu dibuat |
| used_at | DATETIME | Waktu digunakan |

### audit_log
| Kolom | Tipe | Keterangan |
|-------|------|------------|
| id | INT UNSIGNED | PK |
| user_id | INT UNSIGNED | FK → users.id (nullable) |
| action | VARCHAR(50) | Jenis aktivitas |
| description | TEXT | Detail |
| ip_address | VARCHAR(45) | IP client |
| user_agent | VARCHAR(255) | Browser info |
| created_at | DATETIME | Timestamp |

---

## ⚙️ Gmail App Password (untuk Flask-Mail)

1. Aktifkan **2-Factor Authentication** di akun Google
2. Buka: myaccount.google.com → Security → App passwords
3. Buat app password baru → salin 16 karakter
4. Isi `MAIL_PASSWORD` di `.env` dengan password tersebut

---

## 🛡️ Fitur Keamanan

- ✅ SHA-256 + Salt per pengguna (CSPRNG)
- ✅ OTP 6 digit berlaku 5 menit, sekali pakai
- ✅ Login protection: lock 15 menit setelah 3x gagal
- ✅ Session timeout 30 menit
- ✅ Audit log lengkap semua aktivitas
- ✅ Owner approval system
- ✅ Username otomatis (tidak bisa dimanipulasi user)
- ✅ Status akun: pending/approved/rejected/revoked
