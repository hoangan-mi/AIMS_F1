from flask import Flask, render_template, request, redirect, session, url_for, send_file, jsonify, flash
import sqlite3
import re
import os
import io
import smtplib
import ssl
import time
import secrets
import string
import qrcode
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from email.message import EmailMessage
from datetime import datetime, timedelta
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "aims-utt-secret-key-2026")
app.permanent_session_lifetime = timedelta(days=31)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "aims.db")


def data_path(filename):
    """Đường dẫn file dữ liệu nằm cạnh app.py."""
    return os.path.join(BASE_DIR, filename)


def get_db():
    """Tạo kết nối SQLite an toàn với Row Factory trả về dạng Dict-like."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ==========================================
# KHỞI TẠO CƠ SỞ DỮ LIỆU SQLITE TỰ ĐỘNG
# ==========================================
def init_db():
    with get_db() as conn:
        cur = conn.cursor()
        # Bảng người dùng
        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            department TEXT DEFAULT 'Công trình',
            classroom TEXT DEFAULT '',
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT,
            is_locked INTEGER DEFAULT 0
        );
        """)

        # Bảng tài sản
        cur.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            ID_assets TEXT PRIMARY KEY,
            Auditorium TEXT DEFAULT '',
            Floor TEXT DEFAULT '',
            Room TEXT DEFAULT '',
            Type_asset TEXT NOT NULL,
            Id_type TEXT DEFAULT '',
            Ordinal_number TEXT DEFAULT '',
            Notes TEXT DEFAULT '',
            Description TEXT DEFAULT '',
            Year INTEGER DEFAULT 2024,
            Origin TEXT DEFAULT 'Việt Nam',
            Status TEXT DEFAULT 'Đang hoạt động',
            ATS INTEGER DEFAULT 100,
            is_deleted INTEGER DEFAULT 0,
            deleted_at TEXT,
            deleted_by TEXT,
            created_at TEXT
        );
        """)

        # Bảng cảnh báo
        cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT,
            asset_id TEXT,
            expected_room TEXT,
            scanned_room TEXT,
            type_alert TEXT,
            description TEXT,
            time TEXT,
            status TEXT DEFAULT 'open',
            report_code TEXT,
            feedback_note TEXT,
            handler_username TEXT,
            updated_at TEXT
        );
        """)

        # Bảng lịch sử quét
        cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user TEXT,
            asset_id TEXT,
            room TEXT,
            type TEXT,
            time TEXT
        );
        """)

        # Bảng yêu cầu cấp lại mật khẩu
        cur.execute("""
        CREATE TABLE IF NOT EXISTS password_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            full_name TEXT,
            email TEXT,
            department TEXT,
            classroom TEXT,
            request_time TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            processed_by TEXT,
            processed_time TEXT,
            note TEXT
        );
        """)

        # Bảng phân công kiểm kê khu vực cho Manager
        cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            manager_username TEXT NOT NULL,
            auditorium TEXT NOT NULL DEFAULT 'ALL',
            floor TEXT DEFAULT 'ALL',
            room TEXT DEFAULT 'ALL',
            title TEXT,
            start_date TEXT,
            end_date TEXT,
            status TEXT DEFAULT 'active',
            notes TEXT,
            assigned_by TEXT,
            assigned_at TEXT
        );
        """)

        # Migrations cho các bảng đã tồn tại
        cur.execute("PRAGMA table_info(users)")
        ucols = [c[1] for c in cur.fetchall()]
        if "is_locked" not in ucols:
            cur.execute("ALTER TABLE users ADD COLUMN is_locked INTEGER DEFAULT 0")

        cur.execute("PRAGMA table_info(alerts)")
        acols = [c[1] for c in cur.fetchall()]
        for col in ["report_code", "feedback_note", "handler_username", "updated_at"]:
            if col not in acols:
                cur.execute(f"ALTER TABLE alerts ADD COLUMN {col} TEXT")

        conn.commit()


# Gọi khởi tạo DB khi module được load
init_db()


# ==========================================
# QUẢN LÝ PHIÊN ĐĂNG NHẬP (TIMEOUT 5 PHÚT CHO USER)
# ==========================================
@app.before_request
def expire_login_session():
    if "username" not in session:
        return None

    # Chỉ áp dụng timeout 5 phút cho vai trò 'user'
    if (session.get("role") or "").strip().lower() != "user":
        return None

    login_at = session.get("login_at")
    if not isinstance(login_at, (int, float)) or (time.time() - login_at >= 5 * 60):
        session.clear()
        if request.endpoint == "api_asset":
            return {"status": "error", "message": "Phiên đăng nhập đã hết hạn sau 5 phút."}, 401
        return redirect(url_for("login", next=request.path))

    return None


# ==========================================
# PHÂN QUYỀN (RBAC)
# ==========================================
def require_role(roles):
    def wrapper(func):
        def decorated(*args, **kwargs):
            if "username" not in session:
                return redirect("/login")

            if session.get("role") not in roles:
                return render_template("no_permission.html"), 403

            return func(*args, **kwargs)

        decorated.__name__ = func.__name__
        return decorated
    return wrapper


# ==========================================
# CÁC HÀM TIỆN ÍCH NGƯỜI DÙNG & PHÂN CÔNG
# ==========================================
def get_user_by_username(username):
    if not username:
        return None
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return dict(row) if row else None


def get_user_by_email(email):
    if not email:
        return None
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE LOWER(TRIM(email)) = LOWER(?)", (email.strip(),)).fetchone()
        return dict(row) if row else None


def save_user_password(username, new_password):
    """Cập nhật mật khẩu đã băm vào SQLite."""
    hashed = generate_password_hash(new_password)
    with get_db() as conn:
        res = conn.execute("UPDATE users SET password = ? WHERE username = ?", (hashed, username.strip()))
        conn.commit()
        return res.rowcount > 0


def generate_random_password(length=8):
    """Tạo mật khẩu ngẫu nhiên gồm cả chữ và số (ví dụ: aB3k8Px9)."""
    chars = string.ascii_letters + string.digits
    while True:
        pwd = ''.join(secrets.choice(chars) for _ in range(length))
        if any(c.isalpha() for c in pwd) and any(c.isdigit() for c in pwd):
            return pwd


def generate_report_code():
    """Tạo mã báo cáo sự cố hư hỏng duy nhất: BH-YYYYMMDD-XXXX."""
    today = datetime.now().strftime("%Y%m%d")
    rnd = ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(4))
    return f"BH-{today}-{rnd}"


def get_manager_assignments(username, active_only=True):
    """Lấy danh sách các phân công kiểm kê của manager."""
    with get_db() as conn:
        q = "SELECT * FROM audit_assignments WHERE manager_username = ?"
        if active_only:
            q += " AND status = 'active'"
        q += " ORDER BY id DESC"
        rows = conn.execute(q, (username,)).fetchall()
        return [dict(r) for r in rows]


def check_manager_assigned_scope(username, building, floor, room):
    """
    Kiểm tra xem Manager có được phân công kiểm kê khu vực (building, floor, room) hay không.
    Trả về: (is_assigned, list_of_active_assignments)
    Nếu manager không có phân công nào đang hoạt động -> trả về (True, [])
    Nếu manager có phân công:
      Nếu khớp ít nhất 1 phân công -> (True, active_assignments)
      Nếu không khớp -> (False, active_assignments)
    """
    assignments = get_manager_assignments(username, active_only=True)
    if not assignments:
        return True, []

    bld_norm = (building or "").strip().upper()
    flr_norm = str(floor or "").strip()
    room_norm = str(room or "").strip().upper()

    for a in assignments:
        a_bld = (a.get("auditorium") or "ALL").strip().upper()
        a_flr = str(a.get("floor") or "ALL").strip()
        a_room = str(a.get("room") or "ALL").strip().upper()

        bld_ok = (a_bld in ("ALL", "", "TẤT CẢ")) or (a_bld == bld_norm)
        flr_ok = (a_flr in ("ALL", "", "TẤT CẢ")) or (a_flr == flr_norm)
        room_ok = (a_room in ("ALL", "", "TẤT CẢ")) or (a_room == room_norm)

        if bld_ok and flr_ok and room_ok:
            return True, assignments

    return False, assignments


# ==========================================
# TẢI DANH SÁCH TÀI SẢN VÀ TÍNH ATS ĐỘNG
# ==========================================
def load_assets(include_deleted=False):
    """
    Tải tài sản từ SQLite và tính điểm ATS động:
    - ATS gốc mặc định 100
    - Khấu hao: mỗi năm sử dụng trừ 1 điểm
    - Báo hỏng chưa xử lý: trừ 5 điểm/lần
    """
    assets = {}
    with get_db() as conn:
        damage_loss_by_asset = {}
        alerts = conn.execute("""
            SELECT asset_id FROM alerts 
            WHERE type_alert = 'damage' 
            AND LOWER(TRIM(status)) NOT IN ('resolved', 'da xu ly', 'đã xử lý', 'hoàn thành', 'từ chối', 'rejected')
        """).fetchall()
        for a in alerts:
            aid = (a["asset_id"] or "").strip().upper()
            if aid:
                damage_loss_by_asset[aid] = damage_loss_by_asset.get(aid, 0) + 5

        if include_deleted:
            rows = conn.execute("SELECT * FROM assets ORDER BY ID_assets ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM assets WHERE is_deleted = 0 ORDER BY ID_assets ASC").fetchall()

        current_year = datetime.now().year
        for r in rows:
            asset = dict(r)
            aid = asset["ID_assets"]
            aid_norm = (aid or "").strip().upper()

            try:
                original_ats = int(asset.get("ATS") or 100)
            except:
                original_ats = 100

            try:
                year = int(asset.get("Year") or current_year)
                years_used = max(0, current_year - year)
                depreciation = years_used * 1
            except:
                depreciation = 0

            damage_loss = damage_loss_by_asset.get(aid_norm, 0)
            final_ats = max(0, original_ats - depreciation - damage_loss)
            asset["ATS"] = final_ats
            asset["ATS_value"] = final_ats

            detail = []
            if depreciation > 0:
                detail.append(f"khấu hao: -{depreciation}")
            if damage_loss > 0:
                detail.append(f"hỏng chưa xử lý: -{damage_loss}")

            asset["ATS_display"] = f"{final_ats} ({', '.join(detail)})" if detail else str(final_ats)
            assets[aid] = asset

    return assets


def save_alert(user, asset_id, expected_room, scanned_room, alert_type, description="", report_code=None):
    """Lưu cảnh báo vào SQLite."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    status_val = "tiếp nhận" if alert_type == "damage" else "open"
    with get_db() as conn:
        conn.execute("""
            INSERT INTO alerts (user, asset_id, expected_room, scanned_room, type_alert, description, time, status, report_code, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user, asset_id, expected_room, scanned_room, alert_type, description, now_str, status_val, report_code, now_str))
        conn.commit()


# ==========================================
# ĐĂNG NHẬP / ĐĂNG XUẤT
# ==========================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = get_user_by_username(username)
        stored_password = user.get("password", "") if user else ""

        password_is_valid = False
        if stored_password.startswith(("scrypt:", "pbkdf2:")):
            password_is_valid = check_password_hash(stored_password, password)
        else:
            password_is_valid = bool(user) and stored_password == password

        if user and password_is_valid:
            # KIỂM TRA TÀI KHOẢN BỊ KHÓA
            if user.get("is_locked") == 1:
                return render_template("login.html", error="Tài khoản này đã bị khóa bởi Quản trị viên. Vui lòng liên hệ Admin để được hỗ trợ.")

            if not stored_password.startswith(("scrypt:", "pbkdf2:")):
                save_user_password(username, password)

            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["full_name"] = user.get("full_name", "")
            session["email"] = user.get("email", "")
            session["department"] = user.get("department", "Công trình")
            session["classroom"] = user.get("classroom", "")

            is_limited_user = (user.get("role") or "").strip().lower() == "user"
            if is_limited_user:
                session.permanent = True
                session["login_at"] = time.time()
            else:
                session.permanent = False
                session["login_at"] = None

            return redirect("/")

        return render_template("login.html", error="Sai tài khoản hoặc mật khẩu")

    return render_template("login.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    result_type = None
    result_message = None
    message = None
    error = None
    identifier = ""

    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        action = request.form.get("action", "request").strip()

        user = get_user_by_username(identifier)
        if not user:
            user = get_user_by_email(identifier)

        if user:
            username = user["username"]
            with get_db() as conn:
                latest_req = conn.execute("""
                    SELECT * FROM password_requests 
                    WHERE username = ? 
                    ORDER BY id DESC LIMIT 1
                """, (username,)).fetchone()

                if action == "check":
                    if not latest_req:
                        result_type = "pending"
                        result_message = f"Tài khoản <strong>{username}</strong> hiện chưa có yêu cầu cấp lại mật khẩu nào trong hệ thống."
                    elif latest_req["status"] == "pending":
                        result_type = "pending"
                        result_message = f"Yêu cầu cấp lại mật khẩu của bạn (gửi lúc <strong>{latest_req['request_time']}</strong>) đang ở trạng thái <strong>CHỜ QUẢN TRỊ VIÊN DUYỆT</strong>."
                    elif latest_req["status"] == "approved":
                        result_type = "success"
                        default_pwd = username if user.get("role") == "user" else "123456"
                        result_message = f"Quản trị viên đã <strong>PHÊ DUYỆT</strong> yêu cầu của bạn! Mật khẩu đã được đặt lại về: <strong style='font-size:16px;color:#047857'>{default_pwd}</strong>."
                    elif latest_req["status"] == "rejected":
                        result_type = "error"
                        result_message = f"Yêu cầu cấp lại mật khẩu của bạn đã bị từ chối vào lúc <strong>{latest_req['processed_time']}</strong>."
                else:
                    if latest_req and latest_req["status"] == "pending":
                        result_type = "pending"
                        result_message = f"Yêu cầu cấp lại mật khẩu cho tài khoản <strong>{username}</strong> đã được gửi trước đó và hiện đang chờ phê duyệt."
                    else:
                        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        conn.execute("""
                            INSERT INTO password_requests (username, full_name, email, department, classroom, request_time, status)
                            VALUES (?, ?, ?, ?, ?, ?, 'pending')
                        """, (username, user.get("full_name"), user.get("email"), user.get("department"), user.get("classroom"), now_str))
                        conn.commit()
                        result_type = "pending"
                        result_message = f"✔ Đã gửi yêu cầu cấp lại mật khẩu cho tài khoản <strong>{username}</strong> thành công! Đang chờ Quản trị viên duyệt."
        else:
            result_type = "error"
            result_message = "⚠️ Không tìm thấy tài khoản với Mã sinh viên hoặc Email này."

    return render_template(
        "forgot_password.html",
        result_type=result_type,
        result_message=result_message,
        message=message,
        error=error,
        identifier=identifier
    )


@app.route("/password-requests")
@require_role(["admin", "manager"])
def password_requests():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT * FROM password_requests 
            ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
        """).fetchall()
        reqs = [dict(r) for r in rows]
    return render_template("password_requests.html", requests=reqs)


@app.route("/password-requests/<int:req_id>/approve", methods=["POST"])
@require_role(["admin", "manager"])
def approve_password_request(req_id):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        req = conn.execute("SELECT * FROM password_requests WHERE id = ?", (req_id,)).fetchone()
        if req and req["status"] == "pending":
            username = req["username"]
            user = get_user_by_username(username)
            default_pwd = username if (user and user.get("role") == "user") else "123456"
            save_user_password(username, default_pwd)

            conn.execute("""
                UPDATE password_requests 
                SET status = 'approved', processed_by = ?, processed_time = ?, note = ?
                WHERE id = ?
            """, (session.get("username"), now_str, f"Đã đặt lại về: {default_pwd}", req_id))
            conn.commit()

    return redirect(url_for("password_requests"))


@app.route("/password-requests/<int:req_id>/reject", methods=["POST"])
@require_role(["admin", "manager"])
def reject_password_request(req_id):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute("""
            UPDATE password_requests 
            SET status = 'rejected', processed_by = ?, processed_time = ?
            WHERE id = ?
        """, (session.get("username"), now_str, req_id))
        conn.commit()

    return redirect(url_for("password_requests"))


@app.route("/change-password", methods=["GET", "POST"])
@require_role(["admin", "manager", "user"])
def change_password():
    username = session.get("username")
    user = get_user_by_username(username)
    error = None
    success = None

    if request.method == "POST":
        old_password = request.form.get("old_password", "").strip()
        new_password = request.form.get("new_password", "").strip()
        confirm_password = request.form.get("confirm_password", "").strip()

        stored_password = user.get("password", "") if user else ""
        if stored_password.startswith(("scrypt:", "pbkdf2:")):
            old_valid = check_password_hash(stored_password, old_password)
        else:
            old_valid = (stored_password == old_password)

        if not old_valid:
            error = "Mật khẩu hiện tại không chính xác."
        elif len(new_password) < 6:
            error = "Mật khẩu mới phải có ít nhất 6 ký tự."
        elif new_password != confirm_password:
            error = "Mật khẩu xác nhận không trùng khớp với mật khẩu mới."
        else:
            if save_user_password(username, new_password):
                success = "Đổi mật khẩu thành công! Hãy ghi nhớ mật khẩu mới của bạn."
                user = get_user_by_username(username)
            else:
                error = "Không thể cập nhật mật khẩu vào cơ sở dữ liệu. Vui lòng thử lại."

    return render_template("change_password.html", user=user, error=error, success=success)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ==========================================
# TRANG CHỦ & THÔNG TIN CÁ NHÂN
# ==========================================
@app.route("/")
@require_role(["admin", "manager", "user"])
def home():
    current_user = get_user_by_username(session.get("username"))
    return render_template("index.html", current_user=current_user)


@app.route("/profile")
@require_role(["admin", "manager", "user"])
def profile():
    user = get_user_by_username(session.get("username"))
    return render_template("profile.html", user=user)


# ==========================================
# QUẢN LÝ TÀI KHOẢN NGƯỜI DÙNG (ADMIN)
# ==========================================
@app.route("/admin/users")
@require_role(["admin"])
def admin_users():
    query_q = request.args.get("q", "").strip()
    filter_role = request.args.get("role", "").strip()
    filter_status = request.args.get("status", "").strip()
    success = request.args.get("success", "")
    error = request.args.get("error", "")

    sql = "SELECT * FROM users WHERE 1=1"
    params = []

    if query_q:
        sql += " AND (username LIKE ? OR full_name LIKE ? OR email LIKE ? OR classroom LIKE ?)"
        wild = f"%{query_q}%"
        params.extend([wild, wild, wild, wild])

    if filter_role:
        sql += " AND role = ?"
        params.append(filter_role)

    if filter_status == "active":
        sql += " AND (is_locked = 0 OR is_locked IS NULL)"
    elif filter_status == "locked":
        sql += " AND is_locked = 1"

    sql += " ORDER BY CASE role WHEN 'admin' THEN 1 WHEN 'manager' THEN 2 ELSE 3 END, username ASC"

    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()
        users_list = [dict(r) for r in rows]

    return render_template(
        "admin_users.html",
        users=users_list,
        query_q=query_q,
        filter_role=filter_role,
        filter_status=filter_status,
        success=success,
        error=error
    )


@app.route("/admin/users/add", methods=["POST"])
@require_role(["admin"])
def admin_user_add():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "user").strip()
    department = request.form.get("department", "Công trình").strip()
    classroom = request.form.get("classroom", "").strip()

    if not username or not full_name or not email:
        return redirect(url_for("admin_users", error="Vui lòng điền đầy đủ Mã đăng nhập, Họ tên và Email."))

    if get_user_by_username(username):
        return redirect(url_for("admin_users", error=f"Tài khoản '{username}' đã tồn tại trong hệ thống."))

    if get_user_by_email(email):
        return redirect(url_for("admin_users", error=f"Email '{email}' đã được sử dụng bởi tài khoản khác."))

    final_password = password if password else username
    hashed_pwd = generate_password_hash(final_password)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db() as conn:
        conn.execute("""
            INSERT INTO users (username, password, full_name, email, department, classroom, role, created_at, is_locked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (username, hashed_pwd, full_name, email, department, classroom, role, now_str))
        conn.commit()

    return redirect(url_for("admin_users", success=f"Đã tạo thành công tài khoản: {username} ({full_name})"))


@app.route("/admin/users/<username>/edit", methods=["POST"])
@require_role(["admin"])
def admin_user_edit(username):
    username = username.strip()
    user = get_user_by_username(username)
    if not user:
        return redirect(url_for("admin_users", error="Không tìm thấy người dùng cần sửa."))

    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "user").strip()
    is_locked = int(request.form.get("is_locked", 0))
    department = request.form.get("department", "Công trình").strip()
    classroom = request.form.get("classroom", "").strip()
    new_password = request.form.get("new_password", "").strip()

    # Không cho phép admin tự khóa hoặc hạ quyền chính mình
    if username == session.get("username"):
        role = "admin"
        is_locked = 0

    with get_db() as conn:
        if new_password:
            hashed_pwd = generate_password_hash(new_password)
            conn.execute("""
                UPDATE users SET 
                    full_name = ?, email = ?, role = ?, is_locked = ?, 
                    department = ?, classroom = ?, password = ?
                WHERE username = ?
            """, (full_name, email, role, is_locked, department, classroom, hashed_pwd, username))
        else:
            conn.execute("""
                UPDATE users SET 
                    full_name = ?, email = ?, role = ?, is_locked = ?, 
                    department = ?, classroom = ?
                WHERE username = ?
            """, (full_name, email, role, is_locked, department, classroom, username))
        conn.commit()

    return redirect(url_for("admin_users", success=f"Đã cập nhật thông tin tài khoản {username} thành công."))


@app.route("/admin/users/<username>/toggle-lock", methods=["POST"])
@require_role(["admin"])
def admin_user_toggle_lock(username):
    username = username.strip()
    if username == session.get("username"):
        return redirect(url_for("admin_users", error="Bạn không thể tự khóa tài khoản của chính mình."))

    user = get_user_by_username(username)
    if not user:
        return redirect(url_for("admin_users", error="Không tìm thấy người dùng."))

    current_locked = user.get("is_locked") or 0
    new_locked = 0 if current_locked == 1 else 1

    with get_db() as conn:
        conn.execute("UPDATE users SET is_locked = ? WHERE username = ?", (new_locked, username))
        conn.commit()

    action_text = "mở khóa" if new_locked == 0 else "khóa"
    return redirect(url_for("admin_users", success=f"Đã {action_text} tài khoản {username} thành công."))


@app.route("/admin/users/<username>/reset-password", methods=["POST"])
@require_role(["admin"])
def admin_user_reset_password(username):
    username = username.strip()
    user = get_user_by_username(username)
    if not user:
        return redirect(url_for("admin_users", error="Không tìm thấy người dùng."))

    default_pwd = username if user.get("role") == "user" else "123456"
    save_user_password(username, default_pwd)
    return redirect(url_for("admin_users", success=f"Đã đặt lại mật khẩu cho {username} về: {default_pwd}"))


# ==========================================
# QUẢN LÝ & IN LẠI MÃ QR TÀI SẢN (ADMIN, MANAGER)
# ==========================================
@app.route("/admin/qr-management")
@require_role(["admin", "manager"])
def admin_qr_management():
    """Trang tra cứu danh mục tài sản từ Sheet và in lại tem QR khi bị mất/rách."""
    assets = load_assets(include_deleted=False)
    query_q = request.args.get("q", "").strip()
    sel_bld = request.args.get("building", "").strip()
    sel_flr = request.args.get("floor", "").strip()
    sel_room = request.args.get("room", "").strip()

    filtered = {}
    for aid, a in assets.items():
        if query_q and (query_q.lower() not in aid.lower() and query_q.lower() not in (a.get("Type_asset") or "").lower()):
            continue
        if sel_bld and sel_bld.lower() != (a.get("Auditorium") or "").lower():
            continue
        if sel_flr and sel_flr != str(a.get("Floor") or ""):
            continue
        if sel_room and sel_room.lower() != (a.get("Room") or "").lower():
            continue
        filtered[aid] = a

    with get_db() as conn:
        room_rows = conn.execute("SELECT DISTINCT Room FROM assets WHERE is_deleted=0 AND Room != '' ORDER BY Room").fetchall()
        rooms = [r[0] for r in room_rows]

    return render_template(
        "admin_qr.html",
        assets=filtered,
        query_q=query_q,
        sel_bld=sel_bld,
        sel_flr=sel_flr,
        sel_room=sel_room,
        rooms=rooms
    )


@app.route("/api/qr/<asset_id>")
def get_qr_image(asset_id):
    """Xuất hình ảnh mã QR định danh trực tiếp cho tài sản từ Sheet."""
    clean_id = asset_id.strip()
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=2,
    )
    qr.add_data(clean_id)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png", download_name=f"QR_{clean_id}.png")


@app.route("/admin/qr/print")
@require_role(["admin", "manager"])
def admin_qr_print():
    """Trang in tem nhãn tài sản chuẩn A4 (khi mã bị mất hoặc in lại theo phòng)."""
    ids_param = request.args.get("ids", "").strip()
    room_param = request.args.get("room", "").strip()
    bld_param = request.args.get("building", "").strip()

    all_assets = load_assets(include_deleted=False)
    selected_assets = []

    if ids_param:
        id_list = [i.strip() for i in ids_param.split(",") if i.strip()]
        for aid in id_list:
            if aid in all_assets:
                selected_assets.append(all_assets[aid])
    elif room_param:
        for aid, a in all_assets.items():
            if (a.get("Room") or "").strip() == room_param:
                if bld_param and (a.get("Auditorium") or "").strip() != bld_param:
                    continue
                selected_assets.append(a)
    else:
        selected_assets = list(all_assets.values())[:30]

    return render_template("print_labels.html", assets=selected_assets)


@app.route("/admin/qr/export-excel")
@require_role(["admin", "manager"])
def admin_qr_export_excel():
    """Xuất danh sách tài sản kèm mã định danh ra file Excel."""
    assets = load_assets(include_deleted=False)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Danh mục mã QR Tài sản"

    headers = ["STT", "Mã tài sản (ID)", "Loại tài sản", "Tòa", "Tầng", "Phòng", "Năm", "Xuất xứ", "Trạng thái", "Điểm ATS"]
    ws.append(headers)

    # Style header
    header_fill = PatternFill(start_color="1E3A8A", end_color="1E3A8A", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    for cell in ws[1]:
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="center", vertical="center")

    for idx, (aid, a) in enumerate(assets.items(), 1):
        ws.append([
            idx,
            a.get("ID_assets"),
            a.get("Type_asset"),
            a.get("Auditorium"),
            a.get("Floor"),
            a.get("Room"),
            a.get("Year"),
            a.get("Origin"),
            a.get("Status"),
            a.get("ATS_value")
        ])

    for col in ws.columns:
        max_len = max(len(str(cell.value or '')) for cell in col)
        col_letter = openpyxl.utils.get_column_letter(col[0].column)
        ws.column_dimensions[col_letter].width = max(max_len + 3, 12)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    filename = f"Danh_muc_QR_AIMS_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# ==========================================
# BÁO CÁO TỔNG HỢP TOÀN HỆ THỐNG (ADMIN)
# ==========================================
@app.route("/admin/reports")
@require_role(["admin"])
def admin_reports():
    """Báo cáo tổng hợp tình hình tài sản, kết quả kiểm kê và chỉ số ATS toàn hệ thống."""
    assets = load_assets(include_deleted=False)
    total_assets = len(assets)

    with get_db() as conn:
        # Số lượng thanh lý
        liquidated_count = conn.execute("SELECT COUNT(*) FROM assets WHERE is_deleted = 1").fetchone()[0]

        # Lịch sử quét kiểm kê
        scanned_asset_rows = conn.execute("SELECT DISTINCT asset_id FROM scan_history").fetchall()
        scanned_asset_ids = {r[0] for r in scanned_asset_rows if r[0]}
        total_scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]

        # Thống kê cảnh báo
        unresolved_alerts = conn.execute("""
            SELECT * FROM alerts WHERE LOWER(TRIM(status)) NOT IN ('resolved', 'đã xử lý', 'hoàn thành')
        """).fetchall()
        alerts_list = [dict(r) for r in unresolved_alerts]

        wrong_room_count = sum(1 for a in alerts_list if a.get("type_alert") == "wrong_room")
        damage_count = sum(1 for a in alerts_list if a.get("type_alert") == "damage")
        wrong_assignment_count = sum(1 for a in alerts_list if a.get("type_alert") == "wrong_assignment")

    # Tính điểm ATS toàn hệ thống & phân loại chất lượng
    ats_scores = [a["ATS_value"] for a in assets.values()]
    avg_ats = (sum(ats_scores) / len(ats_scores)) if ats_scores else 100.0

    ats_good = [a for a in assets.values() if a["ATS_value"] >= 85]
    ats_fair = [a for a in assets.values() if 70 <= a["ATS_value"] < 85]
    ats_poor = [a for a in assets.values() if a["ATS_value"] < 70]

    ats_good_count = len(ats_good)
    ats_fair_count = len(ats_fair)
    ats_poor_count = len(ats_poor)

    ats_good_pct = (ats_good_count / total_assets * 100) if total_assets > 0 else 0
    ats_fair_pct = (ats_fair_count / total_assets * 100) if total_assets > 0 else 0
    ats_poor_pct = (ats_poor_count / total_assets * 100) if total_assets > 0 else 0

    # Top tài sản ATS thấp nhất cần bảo trì
    sorted_by_ats = sorted(assets.values(), key=lambda x: x["ATS_value"])
    low_ats_assets = [a for a in sorted_by_ats if a["ATS_value"] < 85]

    # Tiến độ kiểm kê
    audited_count = sum(1 for aid in assets.keys() if aid in scanned_asset_ids)
    audit_rate = (audited_count / total_assets * 100) if total_assets > 0 else 0

    # Thống kê theo Tòa nhà (A1 vs A2)
    building_stats = {}
    for a in assets.values():
        bld = (a.get("Auditorium") or "Khác").strip()
        if bld not in building_stats:
            building_stats[bld] = {"total": 0, "audited": 0, "ats_sum": 0}
        building_stats[bld]["total"] += 1
        building_stats[bld]["ats_sum"] += a["ATS_value"]
        if a["ID_assets"] in scanned_asset_ids:
            building_stats[bld]["audited"] += 1

    for bld, data in building_stats.items():
        data["avg_ats"] = data["ats_sum"] / data["total"] if data["total"] > 0 else 100

    # Top nhóm tài sản
    type_counts = {}
    for a in assets.values():
        t = a.get("Type_asset") or "Khác"
        type_counts[t] = type_counts.get(t, 0) + 1
    top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    return render_template(
        "admin_reports.html",
        total_assets=total_assets,
        active_assets=total_assets,
        liquidated_count=liquidated_count,
        total_unresolved_alerts=len(alerts_list),
        damage_count=damage_count,
        wrong_room_count=wrong_room_count,
        wrong_assignment_count=wrong_assignment_count,
        avg_ats=avg_ats,
        ats_good_count=ats_good_count,
        ats_fair_count=ats_fair_count,
        ats_poor_count=ats_poor_count,
        ats_good_pct=ats_good_pct,
        ats_fair_pct=ats_fair_pct,
        ats_poor_pct=ats_poor_pct,
        low_ats_assets=low_ats_assets,
        audited_count=audited_count,
        audit_rate=audit_rate,
        total_scans=total_scans,
        building_stats=building_stats,
        top_types=top_types
    )


@app.route("/admin/reports/export-excel")
@require_role(["admin"])
def admin_reports_export_excel():
    """Xuất báo cáo tổng hợp tình hình tài sản, kiểm kê và ATS ra file Excel nhiều sheet."""
    assets = load_assets(include_deleted=False)
    with get_db() as conn:
        liquidated = conn.execute("SELECT * FROM assets WHERE is_deleted = 1").fetchall()
        total_scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()

    wb = openpyxl.Workbook()
    export_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Bộ style dùng chung
    thin_side = Side(style="thin", color="CBD5E1")
    border_all = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    title_fill = PatternFill(start_color="1E3A8A", end_color="1E3A8A", fill_type="solid")
    sub_fill = PatternFill(start_color="EFF6FF", end_color="EFF6FF", fill_type="solid")
    meta_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    hdr_fill = PatternFill(start_color="1E40AF", end_color="1E40AF", fill_type="solid")
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    good_fill = PatternFill(start_color="DCFCE7", end_color="DCFCE7", fill_type="solid")
    warn_fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")
    bad_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")

    title_font = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    sub_font = Font(name="Calibri", size=10.5, italic=True, color="1E3A8A")
    meta_font = Font(name="Calibri", size=10, color="475569")
    hdr_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    body_font = Font(name="Calibri", size=10.5, color="0F172A")
    bold_font = Font(name="Calibri", size=10.5, bold=True, color="0F172A")
    good_font = Font(name="Calibri", size=10.5, bold=True, color="166534")
    warn_font = Font(name="Calibri", size=10.5, bold=True, color="92400E")
    bad_font = Font(name="Calibri", size=10.5, bold=True, color="991B1B")

    def style_banner(ws, max_col, title_text, subtitle_text):
        last_col = openpyxl.utils.get_column_letter(max_col)
        ws.merge_cells(f"A1:{last_col}1")
        ws["A1"] = title_text
        ws["A1"].font = title_font
        ws["A1"].fill = title_fill
        ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 32

        ws.merge_cells(f"A2:{last_col}2")
        ws["A2"] = subtitle_text
        ws["A2"].font = sub_font
        ws["A2"].fill = sub_fill
        ws["A2"].alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[2].height = 22

    # ==========================================
    # Sheet 1: Tổng quan & Chỉ số ATS
    # ==========================================
    ws1 = wb.active
    ws1.title = "Tổng quan & ATS"
    ws1.views.sheetView[0].showGridLines = True
    style_banner(
        ws1,
        3,
        "BÁO CÁO TỔNG HỢP HỆ THỐNG QUẢN LÝ TÀI SẢN AIMS",
        "Đơn vị: Trường Đại học Công nghệ GTVT (UTT) — Khoa Công trình",
    )
    ws1.merge_cells("A3:C3")
    ws1["A3"] = f"Thời gian xuất báo cáo: {export_ts}"
    ws1["A3"].font = meta_font
    ws1["A3"].fill = meta_fill
    ws1["A3"].alignment = Alignment(horizontal="center", vertical="center")
    ws1.row_dimensions[3].height = 20
    ws1.row_dimensions[4].height = 10

    ws1.append(["STT", "CHỈ SỐ THỐNG KÊ", "GIÁ TRỊ"])
    ws1.row_dimensions[5].height = 26
    for cell in ws1[5]:
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border_all

    ats_scores = [a["ATS_value"] for a in assets.values()]
    avg_ats = (sum(ats_scores) / len(ats_scores)) if ats_scores else 100.0
    kpi_rows = [
        (1, "Tổng số lượng tài sản hoạt động", len(assets), "#,##0"),
        (2, "Số lượng tài sản đã thanh lý", len(liquidated), "#,##0"),
        (3, "Chỉ số ATS trung bình toàn trường", round(avg_ats, 2), "0.00"),
        (4, "Tài sản chất lượng Tốt (ATS >= 85)", sum(1 for s in ats_scores if s >= 85), "#,##0"),
        (5, "Tài sản chất lượng Khá (70 <= ATS < 85)", sum(1 for s in ats_scores if 70 <= s < 85), "#,##0"),
        (6, "Tài sản cần bảo trì (ATS < 70)", sum(1 for s in ats_scores if s < 70), "#,##0"),
        (7, "Tổng số lượt quét kiểm kê", total_scans, "#,##0"),
    ]
    for stt, label, val, num_fmt in kpi_rows:
        ws1.append([stt, label, val])
        r_idx = ws1.max_row
        ws1.row_dimensions[r_idx].height = 24
        for c_idx, cell in enumerate(ws1[r_idx], 1):
            cell.border = border_all
            cell.font = bold_font if c_idx == 3 else body_font
            if r_idx % 2 == 1:
                cell.fill = zebra_fill
            if c_idx == 1:
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif c_idx == 2:
                cell.alignment = Alignment(horizontal="left", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="right", vertical="center")
                cell.number_format = num_fmt

    # Bảng phụ thống kê theo Tòa nhà trên Sheet 1
    ws1.append([])
    bld_title_row = ws1.max_row + 1
    ws1.merge_cells(f"A{bld_title_row}:C{bld_title_row}")
    ws1[f"A{bld_title_row}"] = "THỐNG KÊ TÀI SẢN THEO TÒA NHÀ"
    ws1[f"A{bld_title_row}"].font = hdr_font
    ws1[f"A{bld_title_row}"].fill = title_fill
    ws1[f"A{bld_title_row}"].alignment = Alignment(horizontal="center", vertical="center")
    ws1.row_dimensions[bld_title_row].height = 26

    ws1.append(["Tòa", "Số lượng tài sản", "ATS trung bình (%)"])
    bld_hdr_row = ws1.max_row
    ws1.row_dimensions[bld_hdr_row].height = 24
    for cell in ws1[bld_hdr_row]:
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border_all

    bld_map = {}
    for a in assets.values():
        b = (a.get("Auditorium") or "Khác").strip() or "Khác"
        bld_map.setdefault(b, []).append(a.get("ATS_value", 100))

    for b_name in sorted(bld_map.keys()):
        scores = bld_map[b_name]
        ws1.append([b_name, len(scores), round(sum(scores) / len(scores), 2)])
        r_idx = ws1.max_row
        ws1.row_dimensions[r_idx].height = 22
        for c_idx, cell in enumerate(ws1[r_idx], 1):
            cell.border = border_all
            cell.font = body_font
            if r_idx % 2 == 1:
                cell.fill = zebra_fill
            if c_idx == 1:
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif c_idx == 2:
                cell.alignment = Alignment(horizontal="right", vertical="center")
                cell.number_format = "#,##0"
            else:
                cell.alignment = Alignment(horizontal="right", vertical="center")
                cell.number_format = "0.00"

    ws1.column_dimensions["A"].width = 10
    ws1.column_dimensions["B"].width = 44
    ws1.column_dimensions["C"].width = 22

    # ==========================================
    # Sheet 2: Danh mục tài sản & ATS
    # ==========================================
    ws2 = wb.create_sheet(title="Danh mục tài sản & ATS")
    style_banner(
        ws2,
        10,
        "DANH MỤC TÀI SẢN & CHỈ SỐ SỨC KHỎE TÀI SẢN (ATS)",
        f"Tổng số: {len(assets):,} tài sản hoạt động  |  Thời gian xuất: {export_ts}",
    )
    ws2.append(["STT", "Mã tài sản (ID)", "Tên tài sản", "Tòa", "Tầng", "Phòng", "Năm", "Xuất xứ", "ATS Động (%)", "Trạng thái"])
    ws2.row_dimensions[3].height = 26
    for cell in ws2[3]:
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border_all

    for idx, (aid, a) in enumerate(assets.items(), 1):
        ats_val = a.get("ATS_value") or 0
        ws2.append([
            idx,
            a.get("ID_assets"),
            a.get("Type_asset"),
            a.get("Auditorium"),
            a.get("Floor"),
            a.get("Room"),
            a.get("Year"),
            a.get("Origin"),
            ats_val,
            a.get("Status"),
        ])
        r_idx = ws2.max_row
        ws2.row_dimensions[r_idx].height = 21
        for c_idx, cell in enumerate(ws2[r_idx], 1):
            cell.border = border_all
            cell.font = body_font
            if r_idx % 2 == 0:
                cell.fill = zebra_fill
            if c_idx in (1, 4, 5, 6, 7, 9):
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center")
            if c_idx == 9:
                if ats_val >= 85:
                    cell.fill = good_fill
                    cell.font = good_font
                elif ats_val >= 70:
                    cell.fill = warn_fill
                    cell.font = warn_font
                else:
                    cell.fill = bad_fill
                    cell.font = bad_font

    ws2.freeze_panes = "A4"
    ws2.auto_filter.ref = f"A3:J{ws2.max_row}"
    ws2_widths = [8, 22, 24, 8, 8, 10, 9, 14, 15, 20]
    for c_idx, w in enumerate(ws2_widths, 1):
        ws2.column_dimensions[openpyxl.utils.get_column_letter(c_idx)].width = w

    # ==========================================
    # Sheet 3: Danh sách sự cố & Báo hỏng
    # ==========================================
    ws3 = wb.create_sheet(title="Cảnh báo & Báo hỏng")
    style_banner(
        ws3,
        11,
        "DANH SÁCH CẢNH BÁO & BÁO HỎNG TÀI SẢN",
        f"Tổng số: {len(alerts):,} bản ghi  |  Thời gian xuất: {export_ts}",
    )
    ws3.append(["ID", "Mã báo cáo", "Mã tài sản", "Phòng đúng", "Phòng quét", "Loại cảnh báo", "Mô tả", "Trạng thái", "Thời gian", "Người báo", "Phản hồi BQT"])
    ws3.row_dimensions[3].height = 26
    for cell in ws3[3]:
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border_all

    for al in alerts:
        status_val = al["status"] or ""
        ws3.append([
            al["id"],
            al["report_code"] or "",
            al["asset_id"] or "",
            al["expected_room"] or "",
            al["scanned_room"] or "",
            al["type_alert"] or "",
            al["description"] or "",
            status_val,
            al["time"] or "",
            al["user"] or "",
            al["feedback_note"] or "",
        ])
        r_idx = ws3.max_row
        ws3.row_dimensions[r_idx].height = 22
        for c_idx, cell in enumerate(ws3[r_idx], 1):
            cell.border = border_all
            cell.font = body_font
            if r_idx % 2 == 0:
                cell.fill = zebra_fill
            if c_idx in (1, 4, 5, 6, 8, 9, 10):
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            if c_idx == 8:
                if status_val == "resolved":
                    cell.fill = good_fill
                    cell.font = good_font
                elif status_val in ("open", "pending"):
                    cell.fill = bad_fill
                    cell.font = bad_font
                else:
                    cell.fill = warn_fill
                    cell.font = warn_font

    ws3.freeze_panes = "A4"
    ws3.auto_filter.ref = f"A3:K{ws3.max_row}"
    ws3_widths = [7, 19, 20, 12, 12, 15, 32, 14, 20, 15, 28]
    for c_idx, w in enumerate(ws3_widths, 1):
        ws3.column_dimensions[openpyxl.utils.get_column_letter(c_idx)].width = w

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fname = f"Bao_cao_tong_hop_AIMS_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
    return send_file(buf, as_attachment=True, download_name=fname, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


# ==========================================
# PHÂN CÔNG MANAGER KIỂM KÊ (ADMIN)
# ==========================================
@app.route("/admin/assignments")
@require_role(["admin"])
def admin_assignments():
    """Trang quản trị phân công khu vực kiểm kê cho Manager."""
    success = request.args.get("success", "")
    error = request.args.get("error", "")

    with get_db() as conn:
        assign_rows = conn.execute("""
            SELECT a.*, u.full_name as manager_name, u.email as manager_email
            FROM audit_assignments a
            LEFT JOIN users u ON a.manager_username = u.username
            ORDER BY a.id DESC
        """).fetchall()
        assignments = [dict(r) for r in assign_rows]

        manager_rows = conn.execute("SELECT username, full_name, email FROM users WHERE role = 'manager'").fetchall()
        managers = [dict(r) for r in manager_rows]

        room_rows = conn.execute("SELECT DISTINCT Room FROM assets WHERE is_deleted=0 AND Room != '' ORDER BY Room").fetchall()
        rooms = [r[0] for r in room_rows]

    today_str = datetime.now().strftime("%Y-%m-%d")
    return render_template(
        "admin_assignments.html",
        assignments=assignments,
        managers=managers,
        rooms=rooms,
        today=today_str,
        success=success,
        error=error
    )


@app.route("/admin/assignments/add", methods=["POST"])
@require_role(["admin"])
def admin_assignment_add():
    manager_username = request.form.get("manager_username", "").strip()
    title = request.form.get("title", "").strip()
    auditorium = request.form.get("auditorium", "ALL").strip()
    floor = request.form.get("floor", "ALL").strip()
    room = request.form.get("room", "ALL").strip()
    start_date = request.form.get("start_date", "").strip()
    end_date = request.form.get("end_date", "").strip()
    notes = request.form.get("notes", "").strip()

    if not manager_username or not title:
        return redirect(url_for("admin_assignments", error="Vui lòng chọn Manager và nhập tên đợt kiểm kê."))

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute("""
            INSERT INTO audit_assignments (manager_username, auditorium, floor, room, title, start_date, end_date, status, notes, assigned_by, assigned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
        """, (manager_username, auditorium, floor, room, title, start_date, end_date, notes, session.get("username"), now_str))
        conn.commit()

    return redirect(url_for("admin_assignments", success=f"Đã phân công khu vực (Tòa {auditorium} - Tầng {floor} - Phòng {room}) cho {manager_username}."))


@app.route("/admin/assignments/<int:assignment_id>/toggle-status", methods=["POST"])
@require_role(["admin"])
def admin_assignment_toggle_status(assignment_id):
    new_status = request.form.get("status", "completed").strip()
    with get_db() as conn:
        conn.execute("UPDATE audit_assignments SET status = ? WHERE id = ?", (new_status, assignment_id))
        conn.commit()
    return redirect(url_for("admin_assignments", success="Đã cập nhật trạng thái phân công."))


@app.route("/admin/assignments/<int:assignment_id>/delete", methods=["POST"])
@require_role(["admin"])
def admin_assignment_delete(assignment_id):
    with get_db() as conn:
        conn.execute("DELETE FROM audit_assignments WHERE id = ?", (assignment_id,))
        conn.commit()
    return redirect(url_for("admin_assignments", success="Đã xóa phân công kiểm kê."))


# ==========================================
# QUÉT QR & KIỂM KÊ (ADMIN, MANAGER, USER)
# ==========================================
@app.route("/scan")
@require_role(["admin", "manager", "user"])
def scan_qr():
    role = session.get("role", "user")
    current_user = get_user_by_username(session.get("username"))
    manager_assignments = []
    if role == "manager":
        manager_assignments = get_manager_assignments(session["username"], active_only=True)
    return render_template("scan.html", user_role=role, current_user=current_user, manager_assignments=manager_assignments)


@app.route("/api/asset/<asset_id>", strict_slashes=False)
def api_asset(asset_id):
    """API tra cứu thông tin tài sản cho Camera quét mã QR, kiểm tra sai phòng và sai khu vực phân công."""
    clean_id = asset_id.strip().rstrip("/")
    if "?" in clean_id:
        clean_id = clean_id.split("?")[0].strip()
    if "#" in clean_id:
        clean_id = clean_id.split("#")[0].strip()

    with get_db() as conn:
        row = conn.execute("""
            SELECT * FROM assets 
            WHERE UPPER(TRIM(ID_assets)) = UPPER(TRIM(?))
        """, (clean_id,)).fetchone()

        if not row:
            row = conn.execute("""
                SELECT * FROM assets 
                WHERE REPLACE(UPPER(TRIM(ID_assets)), '-', '') = REPLACE(UPPER(TRIM(?)), '-', '')
            """, (clean_id,)).fetchone()

        if not row:
            return {"status": "error", "message": f"Không tìm thấy tài sản: {clean_id}"}

        asset = dict(row)

        # Tính điểm ATS động
        current_year = datetime.now().year
        year = asset.get("Year") or 2024
        try:
            year = int(year)
        except Exception:
            year = 2024
        depreciation = max(0, current_year - year)

        try:
            original_ats = int(asset.get("ATS") or 100)
        except:
            original_ats = 100

        damage_count = conn.execute("""
            SELECT COUNT(*) FROM alerts 
            WHERE UPPER(TRIM(asset_id)) = UPPER(TRIM(?)) AND type_alert = 'damage' 
            AND LOWER(TRIM(status)) NOT IN ('resolved', 'da xu ly', 'đã xử lý', 'hoàn thành', 'từ chối', 'rejected')
        """, (asset["ID_assets"],)).fetchone()[0]

        ats = max(0, original_ats - depreciation - (damage_count * 5))
        asset["ATS"] = ats
        asset["ATS_value"] = ats

        scanned_room = request.args.get("scan_room", "").strip()
        scanned_building = request.args.get("scan_building", "").strip()
        real_room = (asset.get("Room") or "").strip()
        real_building = (asset.get("Auditorium") or "").strip()
        username = session.get("username", "user")

        is_wrong_room = False
        is_wrong_assignment = False
        assignment_warning = ""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. Kiểm tra sai phòng thực tế so với hệ thống
        if scanned_room:
            room_mismatch = (scanned_room.lower() != real_room.lower())
            bld_mismatch = bool(scanned_building and real_building and (scanned_building.lower() != real_building.lower()))
            
            if room_mismatch or bld_mismatch:
                is_wrong_room = True
                desc = f"Quét tại Tòa {scanned_building or '—'} - Phòng {scanned_room}, nhưng vị trí đúng theo hệ thống là Tòa {real_building or '—'} - Phòng {real_room or '—'}."
                save_alert(username, asset["ID_assets"], real_room, scanned_room, "wrong_room", desc)

        # 2. KIỂM TRA PHÂN CÔNG KIỂM KÊ ĐỐI VỚI MANAGER
        if (session.get("role") or "").strip().lower() == "manager":
            check_bld = scanned_building or real_building
            check_flr = asset.get("Floor") or ""
            check_room = scanned_room or real_room
            is_assigned_ok, active_assigns = check_manager_assigned_scope(username, check_bld, check_flr, check_room)
            if not is_assigned_ok:
                is_wrong_assignment = True
                scopes = [
                    f"Tòa {a['auditorium']}" + (f" - Tầng {a['floor']}" if a.get('floor') and a['floor'] != 'ALL' else "") + (f" - P.{a['room']}" if a.get('room') and a['room'] != 'ALL' else "")
                    for a in active_assigns
                ]
                scope_text = "; ".join(scopes)
                assignment_warning = f"Manager '{username}' đang kiểm kê tại Tòa {check_bld or '—'} - Phòng {check_room or '—'}, nằm ngoài phân công của bạn ({scope_text})."
                save_alert(username, asset["ID_assets"], real_room, check_room, "wrong_assignment", assignment_warning)

        try:
            conn.execute("""
                INSERT INTO scan_history (user, asset_id, room, type, time)
                VALUES (?, ?, ?, ?, ?)
            """, (
                username,
                asset["ID_assets"],
                scanned_room if scanned_room else real_room,
                asset.get("Type_asset", "Thiết bị"),
                now_str
            ))
            conn.commit()
        except Exception as e:
            print(f"Lỗi ghi nhận scan_history: {e}")

    return {
        "status": "ok",
        "data": asset,
        "is_wrong_room": is_wrong_room,
        "is_wrong_assignment": is_wrong_assignment,
        "assignment_warning": assignment_warning,
        "scanned_room": scanned_room,
        "real_room": real_room,
        "scanned_building": scanned_building,
        "real_building": real_building
    }


# ==========================================
# DANH SÁCH & CHI TIẾT TÀI SẢN
# ==========================================
@app.route("/assets")
@require_role(["admin", "manager"])
def assets():
    assets_dict = load_assets(include_deleted=False)
    room = request.args.get("room")
    asset_type = request.args.get("type")

    result = {}
    for aid, asset in assets_dict.items():
        if room and room.lower() not in (asset.get("Room") or "").lower():
            continue
        if asset_type and asset_type.lower() not in (asset.get("Type_asset") or "").lower():
            continue
        result[aid] = asset

    return render_template("assets.html", assets=result)


def generate_asset_id(auditorium, floor, room, id_type, ordinal_num, custom_template=""):
    """
    Sinh mã ID tài sản chuẩn:
    Nếu custom_template có chứa mẫu, giữ tiền tố và tăng số đuôi.
    Nếu không có, theo chuẩn: {Auditorium}-{Floor:02d}-{Room:04d}-{Id_type}-{ordinal_num:02d}
    """
    aud = (auditorium or "TS").strip().upper()

    flr_raw = (floor or "").strip()
    flr_digits = re.sub(r"\D", "", flr_raw)
    flr_str = f"{int(flr_digits):02d}" if flr_digits else (flr_raw or "01")

    rm_clean = (room or "").strip()
    if rm_clean.isdigit():
        room_str = f"{int(rm_clean):04d}"
    else:
        room_str = rm_clean or "0000"

    type_code = (id_type or "TB").strip().upper()

    if custom_template:
        tmpl = custom_template.strip()
        m = re.match(r"^(.*?[^\d])(\d+)$", tmpl)
        if m:
            prefix = m.group(1)
            old_num_str = m.group(2)
            pad_len = max(2, len(old_num_str))
            return f"{prefix}{ordinal_num:0{pad_len}d}"
        elif tmpl.isdigit():
            pad_len = max(2, len(tmpl))
            return f"{aud}-{flr_str}-{room_str}-{type_code}-{ordinal_num:0{pad_len}d}"
        else:
            return f"{tmpl}-{ordinal_num:02d}"

    return f"{aud}-{flr_str}-{room_str}-{type_code}-{ordinal_num:02d}"


def get_next_ordinal_number(conn, room, id_type, auditorium="", floor=""):
    """
    Tìm số thứ tự tiếp theo của một loại tài sản trong phòng/tòa để chống trùng mã.
    """
    rows = conn.execute("""
        SELECT Ordinal_number, ID_assets FROM assets 
        WHERE is_deleted = 0 
        AND (LOWER(TRIM(Room)) = LOWER(TRIM(?)) OR ? = '')
        AND (LOWER(TRIM(Id_type)) = LOWER(TRIM(?)) OR ? = '')
    """, (room or "", room or "", id_type or "", id_type or "")).fetchall()

    max_ord = 0
    for r in rows:
        ord_val = r["Ordinal_number"]
        aid = r["ID_assets"] or ""
        if ord_val is not None:
            m_ord = re.search(r"\d+", str(ord_val))
            if m_ord:
                max_ord = max(max_ord, int(m_ord.group(0)))
        m_id = re.search(r"(\d+)$", aid.strip())
        if m_id:
            max_ord = max(max_ord, int(m_id.group(1)))

    return max_ord + 1


@app.route("/api/assets/suggest-ids")
@require_role(["admin", "manager"])
def api_suggest_asset_ids():
    """API hỗ trợ xem trước danh sách ID sẽ tạo và kiểm tra trùng lặp thời gian thực."""
    room = request.args.get("room", "").strip()
    auditorium = request.args.get("auditorium", "").strip()
    floor = request.args.get("floor", "").strip()
    id_type = request.args.get("id_type", "").strip()
    custom_template = request.args.get("id_template", "").strip()

    try:
        quantity = int(request.args.get("quantity", 1))
    except (ValueError, TypeError):
        quantity = 1
    quantity = max(1, min(quantity, 200))

    start_ord_param = request.args.get("start_ord", "").strip()

    with get_db() as conn:
        if start_ord_param.isdigit() and int(start_ord_param) > 0:
            start_ord = int(start_ord_param)
        else:
            start_ord = get_next_ordinal_number(conn, room, id_type, auditorium, floor)

        suggested = []
        duplicates = []
        for i in range(quantity):
            ord_num = start_ord + i
            aid = generate_asset_id(auditorium, floor, room, id_type, ord_num, custom_template)
            existing = conn.execute("SELECT 1 FROM assets WHERE LOWER(ID_assets) = LOWER(?)", (aid,)).fetchone()
            suggested.append(aid)
            if existing:
                duplicates.append(aid)

        return jsonify({
            "start_ord": start_ord,
            "quantity": quantity,
            "suggested_ids": suggested,
            "duplicates": duplicates,
            "has_duplicate": len(duplicates) > 0
        })


@app.route("/asset/add", methods=["GET", "POST"])
@require_role(["admin", "manager"])
def add_asset():
    error = None
    success = None
    created_assets = []
    form_data = {
        "quantity": "1",
        "ID_assets": "",
        "Auditorium": "",
        "Floor": "",
        "Room": "",
        "Type_asset": "",
        "Id_type": "",
        "Ordinal_number": "",
        "Notes": "",
        "Description": "",
        "Year": str(datetime.now().year),
        "Origin": "Việt Nam",
        "Status": "Đang hoạt động",
        "ATS": "100"
    }

    if request.method == "POST":
        for key in form_data.keys():
            form_data[key] = request.form.get(key, "").strip()

        try:
            quantity = int(form_data.get("quantity") or 1)
        except (ValueError, TypeError):
            quantity = 1
        quantity = max(1, min(quantity, 200))

        if not form_data["Type_asset"]:
            error = "Vui lòng nhập Loại / Tên tài sản."
        else:
            with get_db() as conn:
                # Xác định số thứ tự bắt đầu
                ord_input = form_data.get("Ordinal_number", "").strip()
                if ord_input.isdigit() and int(ord_input) > 0:
                    start_ord = int(ord_input)
                else:
                    start_ord = get_next_ordinal_number(
                        conn,
                        form_data.get("Room", ""),
                        form_data.get("Id_type", ""),
                        form_data.get("Auditorium", ""),
                        form_data.get("Floor", "")
                    )

                items_to_create = []
                duplicate_ids = []

                user_id = form_data.get("ID_assets", "").strip()

                for i in range(quantity):
                    ord_num = start_ord + i
                    if quantity == 1 and user_id and not user_id.endswith(tuple("0123456789")):
                        aid = user_id
                    else:
                        aid = generate_asset_id(
                            form_data.get("Auditorium", ""),
                            form_data.get("Floor", ""),
                            form_data.get("Room", ""),
                            form_data.get("Id_type", ""),
                            ord_num,
                            user_id if ("-" in user_id or any(c.isdigit() for c in user_id)) else ""
                        )

                    existing = conn.execute("SELECT 1 FROM assets WHERE LOWER(ID_assets) = LOWER(?)", (aid,)).fetchone()
                    if existing:
                        duplicate_ids.append(aid)
                    items_to_create.append((aid, ord_num))

                if duplicate_ids:
                    if len(duplicate_ids) == 1:
                        error = f"Mã tài sản '{duplicate_ids[0]}' đã tồn tại trong CSDL SQLite. Vui lòng đổi số thứ tự hoặc phòng để tránh trùng lặp."
                    else:
                        dup_sample = ", ".join(duplicate_ids[:3]) + ("..." if len(duplicate_ids) > 3 else "")
                        error = f"Phát hiện {len(duplicate_ids)} mã tài sản bị trùng trong CSDL ({dup_sample}). Vui lòng điều chỉnh lại số thứ tự bắt đầu."
                else:
                    try:
                        ats_val = int(form_data.get("ATS") or 100)
                    except (ValueError, TypeError):
                        ats_val = 100
                    try:
                        year_val = int(form_data.get("Year") or datetime.now().year)
                    except (ValueError, TypeError):
                        year_val = datetime.now().year

                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    created_ids = []
                    for aid, ord_num in items_to_create:
                        conn.execute("""
                            INSERT INTO assets (
                                ID_assets, Auditorium, Floor, Room, Type_asset,
                                Id_type, Ordinal_number, Notes, Description,
                                Year, Origin, Status, ATS, is_deleted, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                        """, (
                            aid,
                            form_data["Auditorium"],
                            form_data["Floor"],
                            form_data["Room"],
                            form_data["Type_asset"],
                            form_data["Id_type"],
                            str(ord_num),
                            form_data["Notes"],
                            form_data["Description"],
                            year_val,
                            form_data["Origin"],
                            form_data["Status"],
                            ats_val,
                            now_str
                        ))
                        created_ids.append(aid)
                    conn.commit()

                    success = f"Đã xác nhận tạo thành công {len(created_ids)} tài sản mới!"
                    created_assets = created_ids

    return render_template(
        "asset_add.html",
        form_data=form_data,
        error=error,
        success=success,
        created_assets=created_assets
    )


@app.route("/asset/<asset_id>/edit", methods=["GET", "POST"])
@app.route("/asset/edit/<asset_id>", methods=["GET", "POST"])
@require_role(["admin", "manager"])
def edit_asset(asset_id):
    asset_id = asset_id.strip()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM assets WHERE ID_assets = ?", (asset_id,)).fetchone()
        if not row:
            return "Không tìm thấy tài sản để chỉnh sửa trong CSDL", 404
        asset = dict(row)

    error = None
    success = None

    if request.method == "POST":
        updated = dict(asset)
        fields = [
            "Auditorium", "Floor", "Room", "Type_asset", "Id_type",
            "Ordinal_number", "Notes", "Description", "Year", "Origin", "Status", "ATS"
        ]
        for f in fields:
            updated[f] = request.form.get(f, asset.get(f, "")).strip()

        if not updated.get("Type_asset"):
            error = "Loại / Tên tài sản không được để trống."
            asset = updated
        else:
            try:
                ats_val = int(updated.get("ATS") or 100)
            except:
                ats_val = 100
            try:
                year_val = int(updated.get("Year") or datetime.now().year)
            except:
                year_val = datetime.now().year

            with get_db() as conn:
                conn.execute("""
                    UPDATE assets SET 
                        Auditorium = ?, Floor = ?, Room = ?, Type_asset = ?,
                        Id_type = ?, Ordinal_number = ?, Notes = ?, Description = ?,
                        Year = ?, Origin = ?, Status = ?, ATS = ?
                    WHERE ID_assets = ?
                """, (
                    updated["Auditorium"], updated["Floor"], updated["Room"], updated["Type_asset"],
                    updated["Id_type"], updated["Ordinal_number"], updated["Notes"], updated["Description"],
                    year_val, updated["Origin"], updated["Status"], ats_val, asset_id
                ))
                conn.commit()

            return redirect(url_for("asset_detail", asset_id=asset_id))

    return render_template("asset_edit.html", asset=asset, error=error, success=success)


@app.route("/asset/<asset_id>/delete", methods=["POST"])
@require_role(["admin", "manager"])
def delete_asset(asset_id):
    asset_id = asset_id.strip()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute("""
            UPDATE assets 
            SET is_deleted = 1, 
                Status = 'đã xóa khỏi danh sách tài sản', 
                deleted_at = ?, 
                deleted_by = ?
            WHERE ID_assets = ?
        """, (now_str, session.get("username"), asset_id))
        conn.commit()

    return redirect(url_for("liquidated_assets"))


@app.route("/liquidated-assets")
@app.route("/thanh-ly")
@require_role(["admin", "manager"])
def liquidated_assets():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT * FROM assets 
            WHERE is_deleted = 1 
            ORDER BY deleted_at DESC, ID_assets ASC
        """).fetchall()
        liquidated = [dict(r) for r in rows]
    return render_template("liquidated_assets.html", assets=liquidated)


@app.route("/asset/<asset_id>/restore", methods=["POST"])
@require_role(["admin", "manager"])
def restore_asset(asset_id):
    asset_id = asset_id.strip()
    with get_db() as conn:
        conn.execute("""
            UPDATE assets 
            SET is_deleted = 0, 
                Status = 'Đang hoạt động',
                deleted_at = NULL, 
                deleted_by = NULL
            WHERE ID_assets = ?
        """, (asset_id,))
        conn.commit()
    return redirect(url_for("assets"))


@app.route("/asset/<asset_id>", strict_slashes=False)
@require_role(["admin", "manager", "user"])
def asset_detail(asset_id):
    assets_dict = load_assets(include_deleted=True)
    asset = assets_dict.get(asset_id.strip())

    if not asset:
        return "Không tìm thấy tài sản", 404

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db() as conn:
        conn.execute("""
            INSERT INTO scan_history (user, asset_id, room, type, time)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session["username"],
            asset_id,
            asset.get("Room"),
            asset.get("Type_asset"),
            now_str
        ))
        conn.commit()

    scanned_room = request.args.get("scan_room")
    real_room = (asset.get("Room") or "").strip()

    if scanned_room and scanned_room != real_room:
        save_alert(session["username"], asset_id, real_room, scanned_room, "wrong_room")

    return render_template("asset.html", asset=asset)


# ==========================================
# BÁO HỎNG & THEO DÕI BÁO HỎNG (USER, TẤT CẢ VAI TRÒ)
# ==========================================
@app.route("/report/<asset_id>", methods=["GET", "POST"])
@require_role(["admin", "manager", "user"])
def report(asset_id):
    """Gửi báo cáo hư hỏng tài sản kèm sinh mã định danh duy nhất (report_code)."""
    assets_dict = load_assets(include_deleted=True)
    asset = assets_dict.get(asset_id.strip())

    if not asset:
        return redirect("/scan")

    if request.method == "POST":
        description = request.form.get("description", "").strip()
        report_code = generate_report_code()
        save_alert(
            session["username"],
            asset_id,
            asset.get("Room"),
            asset.get("Room"),
            "damage",
            description,
            report_code=report_code
        )
        return render_template("report_success.html", asset=asset, report_code=report_code)

    return render_template("report_form.html", asset=asset)


@app.route("/my-reports")
@require_role(["admin", "manager", "user"])
def my_reports():
    """Trang theo dõi tình trạng tiếp nhận và xử lý đối với các báo hỏng mà User đã gửi."""
    username = session.get("username")
    with get_db() as conn:
        rows = conn.execute("""
            SELECT a.*, ast.Type_asset, ast.Auditorium, ast.Floor, ast.Room as asset_room, ast.Status as asset_status
            FROM alerts a
            LEFT JOIN assets ast ON a.asset_id = ast.ID_assets
            WHERE a.user = ? AND a.type_alert = 'damage'
            ORDER BY a.id DESC
        """, (username,)).fetchall()
        reports_list = [dict(r) for r in rows]

    return render_template("my_reports.html", reports=reports_list)


@app.route("/track-report", methods=["GET", "POST"])
def track_report():
    """Trang tra cứu tiến độ xử lý báo hỏng công khai hoặc nhanh qua mã báo cáo/mã tài sản."""
    query = request.args.get("code") or request.form.get("code", "")
    query = query.strip()
    report_data = None
    not_found = False

    if query:
        with get_db() as conn:
            row = conn.execute("""
                SELECT a.*, ast.Type_asset, ast.Auditorium, ast.Floor, ast.Room as asset_room, ast.Status as asset_status
                FROM alerts a
                LEFT JOIN assets ast ON a.asset_id = ast.ID_assets
                WHERE a.type_alert = 'damage' AND (
                    UPPER(TRIM(a.report_code)) = UPPER(?) OR 
                    UPPER(TRIM(a.asset_id)) = UPPER(?) OR
                    a.id = ?
                )
                ORDER BY a.id DESC LIMIT 1
            """, (query, query, int(query) if query.isdigit() else -1)).fetchone()
            if row:
                report_data = dict(row)
            else:
                not_found = True

    return render_template("track_report.html", report=report_data, query=query, not_found=not_found)


@app.route("/admin/report/<int:alert_id>/update-status", methods=["POST"])
@require_role(["admin", "manager"])
def admin_report_update_status(alert_id):
    """Admin / Manager cập nhật trạng thái xử lý và gửi phản hồi cho người báo hỏng."""
    new_status = request.form.get("status", "tiếp nhận").strip()
    feedback_note = request.form.get("feedback_note", "").strip()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with get_db() as conn:
        conn.execute("""
            UPDATE alerts 
            SET status = ?, feedback_note = ?, handler_username = ?, updated_at = ?
            WHERE id = ?
        """, (new_status, feedback_note, session.get("username"), now_str, alert_id))
        conn.commit()

    return redirect("/abnormal")


# ==========================================
# LỊCH SỬ & BẤT THƯỜNG (ADMIN, MANAGER)
# ==========================================
@app.route("/history")
@require_role(["admin", "manager"])
def history():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM scan_history ORDER BY id DESC").fetchall()
        history_list = [dict(r) for r in rows]
    return render_template("history.html", history=history_list)


@app.route("/abnormal")
@require_role(["admin", "manager"])
def abnormal():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT * FROM alerts 
            WHERE LOWER(TRIM(status)) NOT IN ('resolved', 'đã xử lý', 'hoàn thành')
            ORDER BY id DESC
        """).fetchall()
        abnormal_list = [dict(r) for r in rows]
    return render_template("abnormal.html", abnormal_assets=abnormal_list)


@app.route("/delete_abnormal", methods=["POST"])
@require_role(["admin", "manager"])
def delete_abnormal():
    asset_id = request.form.get("asset_id")
    alert_time = request.form.get("time")

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        if alert_time:
            conn.execute("""
                UPDATE alerts 
                SET status = 'đã xử lý', handler_username = ?, updated_at = ?
                WHERE asset_id = ? AND time = ?
            """, (session.get("username"), now_str, asset_id, alert_time))
        else:
            conn.execute("""
                UPDATE alerts 
                SET status = 'đã xử lý', handler_username = ?, updated_at = ?
                WHERE asset_id = ?
            """, (session.get("username"), now_str, asset_id))
        conn.commit()

    return redirect("/abnormal")


# ==========================================
# RUN SERVER
# ==========================================
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
