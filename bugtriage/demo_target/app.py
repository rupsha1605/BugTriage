"""A tiny shop used as an AUTHORIZED test target for Mode B. Run: python demo_target/app.py (port 5001).
It contains two deliberate bugs: /api/items?q=broken returns 500, and a failed login shows no error message."""
from flask import Flask, jsonify, redirect, request, session

app = Flask(__name__)
app.secret_key = "demo-only"
ITEMS = [{"id": 1, "name": "Desk lamp", "price": 25}, {"id": 2, "name": "Notebook", "price": 4}, {"id": 3, "name": "Backpack", "price": 40}]
NAV = '<nav><a href="/">Home</a> | <a href="/search">Search</a> | <a href="/account">Account</a></nav>'


def page(body, title="Demo Shop"):
    return f"<!doctype html><title>{title}</title>{NAV}{body}"


@app.get("/")
def home():
    return page("<h1>Welcome to Demo Shop</h1><p>Lamps, notebooks and bags.</p>")


@app.get("/search")
def search():
    q = request.args.get("q", "").lower()
    hits = [i for i in ITEMS if q in i["name"].lower()] if q else []
    rows = "".join(f"<li>{i['name']} (${i['price']})</li>" for i in hits)
    return page(f'<h1>Search</h1><form><input id="q" name="q" value="{q}"><button>Go</button></form><ul>{rows}</ul>')


@app.get("/api/items")
def items():
    q = request.args.get("q", "").lower()
    if q == "broken":
        raise RuntimeError("deliberate bug: unhandled query")
    return jsonify(items=[i for i in ITEMS if q in i["name"].lower()])


@app.post("/api/items")
def create_item():
    d = request.get_json(silent=True) or {}
    if not d.get("name"):
        return jsonify(error="name required"), 400
    item = {"id": max([i["id"] for i in ITEMS] + [0]) + 1, "name": d["name"], "price": d.get("price", 0)}
    ITEMS.append(item)
    return jsonify(item), 201


@app.get("/api/items/<int:i>")
def get_item(i):
    item = next((x for x in ITEMS if x["id"] == i), None)
    return (jsonify(item), 200) if item else (jsonify(error="not found"), 404)


@app.delete("/api/items/<int:i>")
def delete_item(i):
    ITEMS[:] = [x for x in ITEMS if x["id"] != i]
    return "", 204


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST" and request.form.get("username") == "demo" and request.form.get("password") == "demo-pass":
        session["user"] = "demo"
        return redirect("/account")
    # deliberate bug: a failed login shows no error message
    return page('<h1>Login</h1><form method="post"><input id="username" name="username"><input id="password" name="password" type="password"><button id="submit">Log in</button></form>')


@app.get("/account")
def account():
    if "user" not in session:
        return redirect("/login")
    return page('<h1 id="welcome">Welcome back, demo</h1><a id="logout" href="/logout">Log out</a>')


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    app.run(port=5001)
