import json
import logging
import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXTENSIONS = {"mp4", "webm", "mov", "mkv"}

os.makedirs(UPLOAD_DIR, exist_ok=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(__name__)
app.config.update(
    # Secret comes from the environment, never written in the code
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=200 * 1024 * 1024,  # 200 MB upload limit
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# ---------- Logging (structured JSON, ready for a SIEM later) ----------
def log_event(event, **fields):
    record = {"event": event, "ip": request.remote_addr, **fields}
    app.logger.info(json.dumps(record))


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT DEFAULT '',
            email TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            address TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS cards (
            user_id INTEGER PRIMARY KEY,
            holder TEXT NOT NULL,
            brand TEXT NOT NULL,
            last4 TEXT NOT NULL,
            expiry TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS videos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    db.commit()
    db.close()


# ---------- Security helpers ----------
@app.before_request
def csrf_protect():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session["csrf_token"].encode()
        if not secrets.compare_digest(sent, expected):
            log_event("csrf_failure", path=request.path)
            abort(400)


@app.context_processor
def inject_csrf():
    return {"csrf_token": session.get("csrf_token", "")}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


# ---------- Routes ----------
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("videos"))
    return redirect(url_for("login"))


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash("Username must be 3-30 letters, numbers or underscores.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                db.commit()
                log_event("register_success", username=username)
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is taken.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            log_event("login_success", username=username)
            return redirect(url_for("videos"))
        log_event("login_failure", username=username)
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("logout", username=session.get("username"))
    session.clear()
    return redirect(url_for("login"))


@app.route("/videos", methods=["GET", "POST"])
@login_required
def videos():
    db = get_db()
    if request.method == "POST":
        file = request.files.get("video")
        title = request.form.get("title", "").strip()[:100]
        if not file or not file.filename:
            flash("Choose a video file.", "error")
        elif not title:
            flash("Give the video a title.", "error")
        else:
            original = secure_filename(file.filename)
            ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
            if ext not in ALLOWED_EXTENSIONS:
                flash("Only mp4, webm, mov and mkv files are allowed.", "error")
            else:
                stored = uuid.uuid4().hex + "." + ext
                file.save(os.path.join(UPLOAD_DIR, stored))
                db.execute(
                    "INSERT INTO videos (user_id, title, original_name, stored_name) "
                    "VALUES (?, ?, ?, ?)",
                    (session["user_id"], title, original, stored),
                )
                db.commit()
                log_event("video_upload", user_id=session["user_id"], file=stored)
                flash("Video uploaded.", "success")
        return redirect(url_for("videos"))

    rows = db.execute(
        "SELECT id, title, original_name, uploaded_at FROM videos "
        "WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    return render_template("videos.html", videos=rows)


@app.route("/videos/<int:video_id>/file")
@login_required
def video_file(video_id):
    row = get_db().execute(
        "SELECT stored_name FROM videos WHERE id = ? AND user_id = ?",
        (video_id, session["user_id"]),
    ).fetchone()
    if row is None:
        abort(404)
    return send_from_directory(UPLOAD_DIR, row["stored_name"])


@app.route("/videos/<int:video_id>/delete", methods=["POST"])
@login_required
def delete_video(video_id):
    db = get_db()
    row = db.execute(
        "SELECT stored_name FROM videos WHERE id = ? AND user_id = ?",
        (video_id, session["user_id"]),
    ).fetchone()
    if row is None:
        abort(404)
    path = os.path.join(UPLOAD_DIR, row["stored_name"])
    if os.path.exists(path):
        os.remove(path)
    db.execute(
        "DELETE FROM videos WHERE id = ? AND user_id = ?",
        (video_id, session["user_id"]),
    )
    db.commit()
    log_event("video_delete", user_id=session["user_id"], video_id=video_id)
    flash("Video deleted.", "success")
    return redirect(url_for("videos"))


def card_brand(number):
    if number.startswith("4"):
        return "Visa"
    if re.match(r"5[1-5]", number):
        return "Mastercard"
    if re.match(r"3[47]", number):
        return "Amex"
    return "Card"


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    db = get_db()
    uid = session["user_id"]
    if request.method == "POST":
        action = request.form.get("action")
        if action == "profile":
            db.execute(
                "UPDATE users SET full_name = ?, email = ?, phone = ?, address = ? "
                "WHERE id = ?",
                (
                    request.form.get("full_name", "").strip()[:100],
                    request.form.get("email", "").strip()[:120],
                    request.form.get("phone", "").strip()[:30],
                    request.form.get("address", "").strip()[:200],
                    uid,
                ),
            )
            db.commit()
            log_event("profile_update", user_id=uid)
            flash("Profile saved.", "success")
        elif action == "card":
            number = re.sub(r"[\s-]", "", request.form.get("card_number", ""))
            expiry = request.form.get("expiry", "").strip()
            holder = request.form.get("holder", "").strip()[:100]
            if not re.fullmatch(r"\d{13,19}", number):
                flash("Enter a valid card number.", "error")
            elif not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", expiry):
                flash("Expiry must look like MM/YY.", "error")
            elif not holder:
                flash("Enter the card holder name.", "error")
            else:
                # Only the last 4 digits are kept. The full number and CVV are never stored.
                db.execute(
                    "INSERT OR REPLACE INTO cards (user_id, holder, brand, last4, expiry) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (uid, holder, card_brand(number), number[-4:], expiry),
                )
                db.commit()
                log_event("card_update", user_id=uid)
                flash("Card saved (last 4 digits only).", "success")
        return redirect(url_for("account"))

    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    card = db.execute("SELECT * FROM cards WHERE user_id = ?", (uid,)).fetchone()
    return render_template("account.html", user=user, card=card)

# ---------- PLANTED FLAWS: demo branch only, never merge ----------
PAYMENT_API_KEY = "q7Zp2Lx9Vt4Rk8Wn3Bs6Yd1Hc5Mf0JgT"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT title FROM videos WHERE title LIKE '%" + q + "%'"
    try:
        rows = get_db().execute(sql).fetchall()
    except sqlite3.Error:
        rows = []
    return "<h1>Results for " + q + "</h1><p>" + str(len(rows)) + " found</p>"
init_db()

if __name__ == "__main__":
    # Localhost by default; the Dockerfile sets HOST=0.0.0.0 for the container
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)