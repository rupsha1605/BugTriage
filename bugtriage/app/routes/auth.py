import re

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from .. import db
from ..models import User

bp = Blueprint("auth", __name__)
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, pw = (request.form.get(k, "").strip() for k in ("name", "email", "password"))
        err = None
        if len(name) < 2:
            err = "Enter your name."
        elif not EMAIL.match(email):
            err = "Enter a valid email address."
        elif len(pw) < 8:
            err = "Password must be at least 8 characters."
        elif User.query.filter_by(email=email.lower()).first():
            err = "That email is already registered."
        if err:
            flash(err, "danger")
        else:
            role = "admin" if User.query.count() == 0 else "tester"  # first user bootstraps the system
            u = User(name=name, email=email.lower(), role=role)
            u.set_password(pw)
            db.session.add(u)
            db.session.commit()
            flash("Account created. Please log in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(email=request.form.get("email", "").strip().lower()).first()
        if u and u.check_password(request.form.get("password", "")):
            login_user(u)
            return redirect(url_for("dashboard.index"))
        flash("Incorrect email or password.", "danger")
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))


@bp.route("/admin/users", methods=["GET", "POST"])
@login_required
def admin_users():
    if current_user.role != "admin":
        return render_template("error.html", code=403, msg="Admins only."), 403
    if request.method == "POST":
        u = db.session.get(User, request.form.get("user_id", type=int))
        role = request.form.get("role")
        if u and role in ("admin", "manager", "developer", "tester"):
            u.role = role
            db.session.commit()
            flash(f"{u.name} is now {role}.", "success")
    return render_template("admin_users.html", users=User.query.order_by(User.name).all())
