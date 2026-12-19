"""Demo website with KNOWN, deliberately planted defects. An AUTHORIZED scan target for testing the scanner.
Run:  python demo_site/app.py   (port 5002). The scanner needs SCANNER_ALLOW_PRIVATE_TARGETS=1 to scan localhost.

Planted defects (ground truth used by evaluation/scanner_eval.py):
  /missing-page   404 target linked from the main navigation
  /crash          returns HTTP 500
  /slow           takes 6 s to respond (scan timeout)
  /js-error       throws an uncaught JavaScript error on load
  banner image    /static/banner-missing.png is used on 3 pages (one finding, 3 occurrences)
  /signup         min>max constraint, invalid pattern regex, unlabeled field, button that throws on click
  /config.js      contains a fake AWS-style key (AWS's documented example value)
  every page      no security headers; sessionid cookie without HttpOnly
Clean on purpose: /, /about, /contact. Excluded from crawling: /logout, /delete-account. /members needs a login.
"""
import os
import time

from flask import Flask, make_response, redirect, request, session

app = Flask(__name__)
app.secret_key = "demo-site-only"
STATE = {"fix_banner": False}
PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000002000001e221bc330000000049454e44ae426082")


def page(title, body, extra_head=""):
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>{extra_head}</head><body>'
            '<header><nav aria-label="Main"><a href="/">Home</a> <a href="/about">About</a> <a href="/contact">Contact</a> '
            '<a href="/signup">Sign up</a> <a href="/gallery">Gallery</a> <a href="/team">Team</a> <a href="/news">News</a> '
            '<a href="/js-error">Reports</a> <a href="/missing-page">Pricing</a> <a href="/crash">Status</a> <a href="/slow">Archive</a> '
            '<a href="/members">Members</a></nav></header>'
            f'<main><h1>{title}</h1>{body}</main></body></html>')


def banner():
    return '<img src="/static/banner-missing.png" alt="Banner" width="40" height="20">'


@app.get("/")
def home():
    r = make_response(page("Welcome to Demo Site", '<p>A small site for testing.</p><img src="/static/logo.png" alt="Logo" width="20" height="20">'
                           '<p><a href="/about?ref=1">About A</a> <a href="/about?ref=2">About B</a> <a href="/about?ref=3">About C</a> '
                           '<a href="/logout">Log out</a> <a href="/delete-account">Delete account</a> <a href="https://example.org/">External</a></p>',
                           '<script src="/config.js"></script>'))
    r.set_cookie("sessionid", "abc123")
    return r


@app.get("/config.js")
def config_js():
    return app.response_class('window.CFG = {awsKey: "AKIAIOSFODNN7EXAMPLE"};', mimetype="application/javascript")


@app.get("/static/logo.png")
def logo():
    return app.response_class(PNG, mimetype="image/png")


@app.get("/static/banner-missing.png")
def banner_img():
    return app.response_class(PNG, mimetype="image/png") if STATE["fix_banner"] else ("Not found", 404)


@app.get("/about")
def about():
    return page("About us", "<p>We make demo software.</p>")


@app.get("/contact")
def contact():
    return page("Contact", '<form action="/contact/send" method="post"><label for="email">Email</label><input id="email" name="email" type="email" required>'
                           '<button type="submit">Send</button></form>')


@app.get("/gallery")
def gallery():
    return page("Gallery", banner() + "<p>Photos.</p>")


@app.get("/team")
def team():
    return page("Team", banner() + "<p>Our people.</p>")


@app.get("/news")
def news():
    return page("News", banner() + "<p>Latest news.</p>")


@app.get("/signup")
def signup():
    return page("Sign up", '<form action="/signup/submit" method="post" id="signup">'
                '<label for="email">Email</label><input id="email" name="email" type="email" required>'
                '<input name="nickname" type="text" required>'
                '<label for="age">Age</label><input id="age" name="age" type="number" min="10" max="5">'
                '<label for="code">Code</label><input id="code" name="code" pattern="[">'
                '<button type="submit">Create account</button></form>'
                '<button type="button" id="tips" onclick="undefinedFunction()">Show tips</button>'
                '<button type="button" onclick="alert(1)">Delete account</button>')


@app.get("/js-error")
def js_error():
    return page("Reports", "<p>Loading reports...</p><script>throw new Error('Demo reports failed to initialise');</script>")


@app.get("/crash")
def crash():
    return "Internal Server Error", 500


@app.get("/slow")
def slow():
    time.sleep(6)
    return page("Archive", "<p>Slow page.</p>")


@app.get("/members")
def members():
    return page("Members area", "<p>Secret members content.</p>") if session.get("user") else redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST" and request.form.get("username") == "demo" and request.form.get("password") == os.environ.get("DEMO_SITE_PASSWORD", "demo-pass"):
        session["user"] = "demo"
        return redirect("/members")
    return page("Log in", '<form method="post"><label for="username">Username</label><input id="username" name="username">'
                          '<label for="password">Password</label><input id="password" name="password" type="password"><button id="submit">Log in</button></form>')


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.get("/delete-account")
def delete_account():
    raise RuntimeError("must never be requested by the scanner")


if __name__ == "__main__":
    app.run(port=5002, threaded=True)
