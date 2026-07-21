import os
import hashlib
import secrets
import random
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for, session, flash, jsonify)
from flask_mysqldb import MySQL
from flask_mail import Mail, Message
from dotenv import load_dotenv

load_dotenv()

# ──────────────────────────────────────────────────────────────────
# App & Config
# ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'fallback-secret-key')
app.permanent_session_lifetime = timedelta(minutes=30)

# MySQL
app.config['MYSQL_HOST']     = os.getenv('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER']     = os.getenv('MYSQL_USER', 'root')
app.config['MYSQL_PASSWORD'] = os.getenv('MYSQL_PASSWORD', '')
app.config['MYSQL_DB']       = os.getenv('MYSQL_DB', 'auth_sha256')
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

# Flask-Mail
app.config['MAIL_SERVER']         = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT']           = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS']        = os.getenv('MAIL_USE_TLS', 'True') == 'True'
app.config['MAIL_USERNAME']       = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD']       = os.getenv('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER')

mysql = MySQL(app)
mail  = Mail(app)

# ──────────────────────────────────────────────────────────────────
# Helpers — Kriptografi SHA-256 + Salt
# ──────────────────────────────────────────────────────────────────
def generate_salt() -> str:
    """Buat salt acak 32-byte menggunakan Python secrets (CSPRNG)."""
    return secrets.token_hex(32)          # 64 karakter hex


def hash_password(password: str, salt: str) -> str:
    """
    Gabungkan password + salt, lalu hash menggunakan SHA-256.
    Mengembalikan hex digest 64 karakter.
    """
    combined = password + salt
    return hashlib.sha256(combined.encode('utf-8')).hexdigest()


def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    """Verifikasi password dengan menghash ulang dan membandingkan."""
    return hash_password(password, salt) == stored_hash


# ──────────────────────────────────────────────────────────────────
# Helpers — Username Otomatis
# ──────────────────────────────────────────────────────────────────
def generate_username(created_at: datetime) -> str:
    """
    Format: [YYYY][NNNN]
    Contoh: 20260001, 20260002, 20270001
    Dijamin unik via query MAX + lock baris.
    """
    year = created_at.strftime('%Y')
    cur = mysql.connection.cursor()
    cur.execute(
        "SELECT MAX(CAST(SUBSTRING(username, 5) AS UNSIGNED)) AS last_seq "
        "FROM users WHERE username LIKE %s AND username IS NOT NULL",
        (f"{year}%",)
    )
    row = cur.fetchone()
    cur.close()
    last_seq = row['last_seq'] if row and row['last_seq'] else 0
    new_seq  = last_seq + 1
    return f"{year}{new_seq:04d}"


# ──────────────────────────────────────────────────────────────────
# Helpers — OTP
# ──────────────────────────────────────────────────────────────────
def generate_otp() -> str:
    """Buat OTP 6 digit acak."""
    return f"{random.randint(0, 999999):06d}"


def send_otp_email(user: dict, otp_code: str) -> None:
    """Kirim OTP ke email pengguna via Flask-Mail."""
    msg = Message(
        subject="Kode OTP Verifikasi Akun Anda",
        recipients=[user['email']]
    )
    msg.html = render_template(
        'email_otp.html',
        full_name=user['full_name'],
        otp_code=otp_code,
        valid_minutes=5
    )
    mail.send(msg)


# ──────────────────────────────────────────────────────────────────
# Helpers — Audit Log
# ──────────────────────────────────────────────────────────────────
def log_activity(action: str, description: str = '', user_id=None) -> None:
    ip         = request.remote_addr
    user_agent = request.user_agent.string[:255]
    cur = mysql.connection.cursor()
    cur.execute(
        "INSERT INTO audit_log (user_id, action, description, ip_address, user_agent) "
        "VALUES (%s, %s, %s, %s, %s)",
        (user_id, action, description, ip, user_agent)
    )
    mysql.connection.commit()
    cur.close()


# ──────────────────────────────────────────────────────────────────
# Decorators — Auth Guards
# ──────────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Silakan login terlebih dahulu.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def owner_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('role') != 'owner':
            flash('Akses ditolak. Hanya Owner yang diizinkan.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated


# ──────────────────────────────────────────────────────────────────
# Routes — Registrasi
# ──────────────────────────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        email     = request.form.get('email', '').strip().lower()
        phone     = request.form.get('phone', '').strip()
        address   = request.form.get('address', '').strip()
        password  = request.form.get('password', '')
        confirm   = request.form.get('confirm_password', '')

        # Validasi dasar
        if not all([full_name, email, phone, address, password, confirm]):
            flash('Semua kolom wajib diisi.', 'danger')
            return render_template('register.html')

        if password != confirm:
            flash('Password dan konfirmasi password tidak cocok.', 'danger')
            return render_template('register.html')

        if len(password) < 8:
            flash('Password minimal 8 karakter.', 'danger')
            return render_template('register.html')

        cur = mysql.connection.cursor()

        # Cek email duplikat
        cur.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cur.fetchone():
            flash('Email sudah terdaftar.', 'danger')
            cur.close()
            return render_template('register.html')

        # Cek apakah owner sudah ada
        cur.execute("SELECT id FROM users WHERE role = 'owner' LIMIT 1")
        owner_exists = cur.fetchone()

        role   = 'member' if owner_exists else 'owner'
        status = 'approved' if role == 'owner' else 'pending'

        # Kriptografi: generate salt → hash password
        salt          = generate_salt()
        password_hash = hash_password(password, salt)

        cur.execute(
            "INSERT INTO users (full_name, email, phone, address, "
            "password_hash, salt, role, status) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (full_name, email, phone, address,
             password_hash, salt, role, status)
        )
        mysql.connection.commit()
        new_id = cur.lastrowid

        # Jika Owner → buat username langsung
        if role == 'owner':
            username = generate_username(datetime.now())
            cur.execute("UPDATE users SET username = %s WHERE id = %s",
                        (username, new_id))
            mysql.connection.commit()

        cur.close()
        log_activity('REGISTER',
                     f"Registrasi akun baru: {email} | Role: {role}",
                     user_id=new_id)

        if role == 'owner':
            flash('Selamat! Anda terdaftar sebagai Owner. Silakan login.', 'success')
        else:
            flash('Registrasi berhasil! Tunggu persetujuan dari Owner.', 'info')

        return redirect(url_for('login'))

    return render_template('register.html')


# ──────────────────────────────────────────────────────────────────
# Routes — Login
# ──────────────────────────────────────────────────────────────────
@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM users WHERE email = %s", (email,))
        user = cur.fetchone()

        if not user:
            flash('Email atau password salah.', 'danger')
            log_activity('LOGIN_FAIL', f"Email tidak ditemukan: {email}")
            cur.close()
            return render_template('login.html')

        # Cek status akun
        if user['status'] == 'pending':
            flash('Akun Anda belum disetujui oleh Owner.', 'warning')
            cur.close()
            return render_template('login.html')

        if user['status'] in ('rejected', 'revoked'):
            flash('Akun Anda tidak dapat digunakan.', 'danger')
            cur.close()
            return render_template('login.html')

        # Cek lock akun
        if user['lock_until'] and datetime.now() < user['lock_until']:
            sisa = int((user['lock_until'] - datetime.now()).total_seconds() // 60) + 1
            flash(f'Akun terkunci. Coba lagi dalam {sisa} menit.', 'danger')
            cur.close()
            return render_template('login.html')

        # Verifikasi password: ambil salt → hash → bandingkan
        if not verify_password(password, user['salt'], user['password_hash']):
            new_attempts = user['failed_attempts'] + 1
            if new_attempts >= 3:
                lock_time = datetime.now() + timedelta(minutes=15)
                cur.execute(
                    "UPDATE users SET failed_attempts=%s, lock_until=%s WHERE id=%s",
                    (new_attempts, lock_time, user['id'])
                )
                flash('Terlalu banyak percobaan gagal. Akun dikunci 15 menit.', 'danger')
                log_activity('ACCOUNT_LOCKED',
                             f"Akun dikunci: {email}", user_id=user['id'])
            else:
                cur.execute(
                    "UPDATE users SET failed_attempts=%s WHERE id=%s",
                    (new_attempts, user['id'])
                )
                remaining = 3 - new_attempts
                flash(f'Password salah. Sisa percobaan: {remaining}', 'danger')
                log_activity('LOGIN_FAIL',
                             f"Password salah ({new_attempts}x): {email}",
                             user_id=user['id'])
            mysql.connection.commit()
            cur.close()
            return render_template('login.html')

        # Login berhasil → reset failed_attempts
        cur.execute(
            "UPDATE users SET failed_attempts=0, lock_until=NULL WHERE id=%s",
            (user['id'],)
        )
        mysql.connection.commit()

        # Generate & simpan OTP
        otp_code = generate_otp()
        cur.execute(
            "INSERT INTO otp_akses (user_id, otp_code) VALUES (%s, %s)",
            (user['id'], otp_code)
        )
        mysql.connection.commit()
        cur.close()

        log_activity('LOGIN_SUCCESS', f"Login berhasil: {email}", user_id=user['id'])
        log_activity('OTP_GENERATED', f"OTP dibuat untuk: {email}", user_id=user['id'])

        # ─── GANTI DARI SINI (PASTIKAN INDENTASI LURUS) ───
        try:
            # Mengirimkan objek 'user' utuh (bukan user['email'] murni)
            send_otp_email(user, otp_code) 
        except Exception as e:
            print("\n!!! ERROR FLASK-MAIL TERDETEKSI !!!")
            print("Pesan Error:", str(e))
            import traceback
            traceback.print_exc()
            app.logger.error(f"Gagal kirim email OTP: {e}")
        # ──────────────────────────────────────────────────

        # Simpan data sementara di session (belum login penuh)
        session['pre_auth_user_id'] = user['id']
        session['pre_auth_email']   = user['email']

        flash('Kode OTP telah dikirim ke email Anda.', 'info')
        return redirect(url_for('verify_otp'))

    return render_template('login.html')


# ──────────────────────────────────────────────────────────────────
# Routes — Verifikasi OTP
# ──────────────────────────────────────────────────────────────────
@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if 'pre_auth_user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['pre_auth_user_id']

    if request.method == 'POST':
        otp_input = request.form.get('otp_code', '').strip()

        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT * FROM otp_akses "
            "WHERE user_id=%s AND is_used=0 "
            "ORDER BY created_at DESC LIMIT 1",
            (user_id,)
        )
        otp_row = cur.fetchone()

        if not otp_row:
            flash('Tidak ada OTP aktif. Silakan login kembali.', 'danger')
            session.pop('pre_auth_user_id', None)
            session.pop('pre_auth_email', None)
            cur.close()
            return redirect(url_for('login'))

        # Cek kedaluwarsa (5 menit)
        age = datetime.now() - otp_row['created_at']
        if age.total_seconds() > 300:
            log_activity('OTP_EXPIRED', 'OTP kedaluwarsa', user_id=user_id)
            flash('OTP sudah kedaluwarsa. Silakan login kembali untuk mendapatkan OTP baru.', 'warning')
            session.pop('pre_auth_user_id', None)
            session.pop('pre_auth_email', None)
            cur.close()
            return redirect(url_for('login'))

        # Verifikasi kode OTP
        if otp_input != otp_row['otp_code']:
            log_activity('OTP_FAIL', f"OTP salah: {otp_input}", user_id=user_id)
            flash('Kode OTP salah.', 'danger')
            cur.close()
            return render_template('verify_otp.html')

        # OTP valid → tandai sudah digunakan
        cur.execute(
            "UPDATE otp_akses SET is_used=1, used_at=%s WHERE id=%s",
            (datetime.now(), otp_row['id'])
        )

        # Ambil data user
        cur.execute("SELECT * FROM users WHERE id=%s", (user_id,))
        user = cur.fetchone()

        # Buat username jika belum ada
        if not user['username']:
            username = generate_username(user['created_at'])
            cur.execute("UPDATE users SET username=%s WHERE id=%s",
                        (username, user_id))

        mysql.connection.commit()
        cur.close()

        log_activity('OTP_SUCCESS', 'OTP berhasil diverifikasi', user_id=user_id)

        # Set session penuh
        session.permanent = True
        session['user_id']  = user['id']
        session['email']    = user['email']
        session['role']     = user['role']
        session['username'] = user['username'] or generate_username(user['created_at'])
        session.pop('pre_auth_user_id', None)
        session.pop('pre_auth_email', None)

        flash('Verifikasi berhasil! Selamat datang.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('verify_otp.html')


# ──────────────────────────────────────────────────────────────────
# Routes — Resend OTP
# ──────────────────────────────────────────────────────────────────
@app.route('/resend-otp', methods=['POST'])
def resend_otp():
    if 'pre_auth_user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['pre_auth_user_id']
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE id=%s", (user_id,))
    user = cur.fetchone()

    otp_code = generate_otp()
    cur.execute(
        "INSERT INTO otp_akses (user_id, otp_code) VALUES (%s, %s)",
        (user_id, otp_code)
    )
    mysql.connection.commit()
    cur.close()

    log_activity('OTP_GENERATED', 'OTP baru dibuat (resend)', user_id=user_id)

    try:
        send_otp_email(user, otp_code)
        flash('OTP baru telah dikirim ke email Anda.', 'info')
    except Exception as e:
        app.logger.error(f"Gagal kirim resend OTP: {e}")
        flash('Gagal mengirim OTP. Silakan coba lagi.', 'danger')

    return redirect(url_for('verify_otp'))


# ──────────────────────────────────────────────────────────────────
# Routes — Dashboard
# ──────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE id=%s", (session['user_id'],))
    user = cur.fetchone()

    if session['role'] == 'owner':
        # Statistik untuk Owner
        cur.execute("SELECT COUNT(*) AS total FROM users WHERE role='member'")
        total_member = cur.fetchone()['total']

        stats_query = """
            SELECT
              SUM(status='pending')  AS pending,
              SUM(status='approved') AS approved,
              SUM(status='rejected') AS rejected,
              SUM(status='revoked')  AS revoked
            FROM users WHERE role='member'
        """
        cur.execute(stats_query)
        status_stats = cur.fetchone()

        cur.execute(
            "SELECT COUNT(*) AS total FROM otp_akses "
            "WHERE DATE(created_at)=CURDATE()"
        )
        otp_today = cur.fetchone()['total']

        cur.execute(
            "SELECT COUNT(*) AS total FROM otp_akses WHERE is_used=1"
        )
        otp_verified = cur.fetchone()['total']

        cur.execute(
            "SELECT COUNT(*) AS total FROM audit_log "
            "WHERE action='LOGIN_SUCCESS' AND DATE(created_at)=CURDATE()"
        )
        login_today = cur.fetchone()['total']

        cur.execute(
            "SELECT COUNT(*) AS total FROM users "
            "WHERE lock_until IS NOT NULL AND lock_until > NOW()"
        )
        locked_accounts = cur.fetchone()['total']

        cur.execute(
            "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 10"
        )
        recent_logs = cur.fetchall()
        cur.close()

        return render_template('dashboard_owner.html',
            user=user,
            total_member=total_member,
            status_stats=status_stats,
            otp_today=otp_today,
            otp_verified=otp_verified,
            login_today=login_today,
            locked_accounts=locked_accounts,
            recent_logs=recent_logs
        )
    else:
        cur.close()
        return render_template('dashboard_member.html', user=user)


# ──────────────────────────────────────────────────────────────────
# Routes — Member List (Owner only)
# ──────────────────────────────────────────────────────────────────
@app.route('/members')
@login_required
@owner_required
def member_list():
    cur = mysql.connection.cursor()
    cur.execute(
        "SELECT * FROM users WHERE role='member' ORDER BY created_at DESC"
    )
    members = cur.fetchall()
    cur.close()
    return render_template('member_list.html', members=members)


# ──────────────────────────────────────────────────────────────────
# Routes — Approval Actions (AJAX / POST)
# ──────────────────────────────────────────────────────────────────
@app.route('/member/<int:member_id>/action', methods=['POST'])
@login_required
@owner_required
def member_action(member_id: int):
    action = request.form.get('action')
    allowed_actions = {
        'approve': ('approved', 'APPROVE_MEMBER',   'Anggota disetujui'),
        'reject':  ('rejected', 'REJECT_MEMBER',    'Anggota ditolak'),
        'revoke':  ('revoked',  'REVOKE_MEMBER',    'Akses anggota dicabut'),
        'reactivate': ('approved', 'REACTIVATE_MEMBER', 'Akses anggota diaktifkan kembali'),
    }

    if action not in allowed_actions:
        flash('Aksi tidak valid.', 'danger')
        return redirect(url_for('member_list'))

    new_status, log_action, log_desc = allowed_actions[action]

    cur = mysql.connection.cursor()
    cur.execute(
        "UPDATE users SET status=%s WHERE id=%s AND role='member'",
        (new_status, member_id)
    )
    mysql.connection.commit()

    # Jika approve → buat username jika belum ada
    if action in ('approve', 'reactivate'):
        cur.execute(
            "SELECT username, created_at FROM users WHERE id=%s", (member_id,)
        )
        m = cur.fetchone()
        if m and not m['username']:
            username = generate_username(m['created_at'])
            cur.execute(
                "UPDATE users SET username=%s WHERE id=%s", (username, member_id)
            )
            mysql.connection.commit()

    cur.close()
    log_activity(log_action,
                 f"{log_desc} (ID: {member_id})",
                 user_id=session['user_id'])

    action_labels = {
        'approve': 'disetujui', 'reject': 'ditolak',
        'revoke': 'dicabut aksesnya', 'reactivate': 'diaktifkan kembali'
    }
    flash(f'Anggota berhasil {action_labels[action]}.', 'success')
    return redirect(url_for('member_list'))


# ──────────────────────────────────────────────────────────────────
# Routes — Audit Log (Owner only)
# ──────────────────────────────────────────────────────────────────
@app.route('/audit-log')
@login_required
@owner_required
def audit_log():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT al.*, u.full_name, u.email
        FROM audit_log al
        LEFT JOIN users u ON al.user_id = u.id
        ORDER BY al.created_at DESC
        LIMIT 500
    """)
    logs = cur.fetchall()
    cur.close()
    return render_template('audit_log.html', logs=logs)


# ──────────────────────────────────────────────────────────────────
# Routes — Profile
# ──────────────────────────────────────────────────────────────────
@app.route('/profile')
@login_required
def profile():
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM users WHERE id=%s", (session['user_id'],))
    user = cur.fetchone()
    cur.close()
    return render_template('profile.html', user=user)


# ──────────────────────────────────────────────────────────────────
# Routes — Logout
# ──────────────────────────────────────────────────────────────────
@app.route('/logout')
@login_required
def logout():
    log_activity('LOGOUT',
                 f"Logout: {session.get('email')}",
                 user_id=session.get('user_id'))
    session.clear()
    flash('Anda telah logout.', 'info')
    return redirect(url_for('login'))


# ──────────────────────────────────────────────────────────────────
# Context Processor — inject datetime ke semua template
# ──────────────────────────────────────────────────────────────────
@app.context_processor
def inject_globals():
    def log_badge(action: str) -> str:
        mapping = {
            'LOGIN_SUCCESS':   'bg-success',
            'REGISTER':        'bg-primary',
            'LOGIN_FAIL':      'bg-danger',
            'OTP_FAIL':        'bg-warning text-dark',
            'OTP_GENERATED':   'bg-info text-dark',
            'OTP_SUCCESS':     'bg-success',
            'OTP_EXPIRED':     'bg-warning text-dark',
            'ACCOUNT_LOCKED':  'bg-danger',
            'APPROVE_MEMBER':  'bg-success',
            'REJECT_MEMBER':   'bg-danger',
            'REVOKE_MEMBER':   'bg-secondary',
            'REACTIVATE_MEMBER': 'bg-info text-dark',
            'LOGOUT':          'bg-dark',
        }
        return mapping.get(action, 'bg-secondary')
    return {'now': datetime.now(), 'log_badge': log_badge}


# ──────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True)