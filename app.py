
import os
import sqlite3
from pathlib import Path
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY", "change-this-before-deployment")

DATABASE = os.environ.get("DATABASE_PATH", "instance/ic.db")
Path(DATABASE).parent.mkdir(parents=True, exist_ok=True)

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            points INTEGER DEFAULT 0,
            role TEXT DEFAULT 'member'
        );

        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            source_url TEXT,
            status TEXT DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS reward_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            reason TEXT NOT NULL,
            status TEXT DEFAULT 'Pending',
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
    """)
    db.commit()


@app.before_request
def prepare_database():
    init_db()


def login_required(route):
    @wraps(route)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))
        return route(*args, **kwargs)
    return wrapper


def admin_required(route):
    @wraps(route)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Administrator access required.")
            return redirect(url_for("dashboard"))
        return route(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or len(password) < 8:
            flash("Enter your name, email and a password of at least 8 characters.")
            return redirect(url_for("register"))

        role = "admin" if ADMIN_EMAIL and email == ADMIN_EMAIL else "member"

        try:
            db = get_db()
            db.execute(
                "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
                (name, email, generate_password_hash(password), role)
            )
            db.commit()
            flash("Account created. You can now log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That email address is already registered.")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))

        flash("Incorrect email or password.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()

    user = db.execute(
        "SELECT id, name, email, points FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    cases = db.execute(
        "SELECT * FROM cases WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()

    return render_template("dashboard.html", user=user, cases=cases)


@app.route("/submit-case", methods=["GET", "POST"])
@login_required
def submit_case():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        source_url = request.form.get("source_url", "").strip()

        if not title or not category or not description:
            flash("Please complete all required fields.")
            return redirect(url_for("submit_case"))

        db = get_db()
        db.execute("""
            INSERT INTO cases
            (user_id, title, category, description, source_url)
            VALUES (?, ?, ?, ?, ?)
        """, (
            session["user_id"], title, category,
            description, source_url or None
        ))
        db.commit()

        flash("Your report has been submitted for human review.")
        return redirect(url_for("dashboard"))

    return render_template("submit_case.html")


@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    cases = db.execute("""
        SELECT cases.*, users.name, users.email
        FROM cases
        JOIN users ON cases.user_id = users.id
        ORDER BY cases.id DESC
    """).fetchall()

    return render_template("admin.html", cases=cases)


@app.route("/admin/case/<int:case_id>", methods=["POST"])
@admin_required
def update_case(case_id):
    status = request.form.get("status", "")

    allowed = {"Pending", "Under Review", "Verified", "Rejected"}

    if status not in allowed:
        flash("Invalid status.")
        return redirect(url_for("admin_dashboard"))

    db = get_db()
    db.execute(
        "UPDATE cases SET status = ? WHERE id = ?",
        (status, case_id)
    )
    db.commit()

    flash("Case status updated.")
    return redirect(url_for("admin_dashboard"))


@app.errorhandler(404)
def not_found(error):
    return "Page not found.", 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
