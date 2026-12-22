import os, sqlite3, math, secrets
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash as hashpw, check_password_hash

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_hex(16), SESSION_COOKIE_SAMESITE="Lax")
DB = os.path.join(app.root_path, "db.sqlite")
MANAGER_CODE = os.environ.get("MANAGER_CODE", "MGR2026")

SCHEMA = """
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT, name TEXT, email TEXT, phone TEXT);
CREATE TABLE events(id INTEGER PRIMARY KEY, guest_id INTEGER REFERENCES users(id), title TEXT, type TEXT, date TEXT, venue TEXT, people INTEGER, status TEXT DEFAULT 'Pending');
CREATE TABLE budgets(event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE, amount REAL, note TEXT);
CREATE TABLE prices(id INTEGER PRIMARY KEY, item TEXT UNIQUE, price REAL);
CREATE TABLE costs(id INTEGER PRIMARY KEY, event_id INTEGER REFERENCES events(id) ON DELETE CASCADE, item TEXT, qty REAL, price REAL);
"""

def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    for u, pw, role, name in [("manager", "manager123", "manager", "Event Manager"), ("guest", "guest123", "guest", "Demo Guest")]:
        con.execute("INSERT INTO users(username,password,role,name,email,phone) VALUES(?,?,?,?,'','')", (u, hashpw(pw), role, name))
    con.executemany("INSERT INTO prices(item,price) VALUES(?,?)", [("Catering per plate", 450), ("Hall rental", 25000), ("Decoration", 15000), ("Photography", 12000)])
    con.execute("INSERT INTO events VALUES(1,2,'Anniversary Dinner','Anniversary','2027-02-14','Garden Hall',80,'Awaiting approval')")
    con.execute("INSERT INTO budgets VALUES(1,70000,'Initial estimate')")
    con.executemany("INSERT INTO costs(event_id,item,qty,price) VALUES(1,?,?,?)", [("Catering per plate", 80, 450), ("Hall rental", 1, 25000)])
    con.commit()
    con.close()

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = lambda c, r: {d[0]: v for d, v in zip(c.description, r)}
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def q(sql, *a):
    rows = db().execute(sql, a).fetchall()
    db().commit()
    return rows

@app.before_request
def load_user():
    r = q("SELECT * FROM users WHERE id=?", session.get("uid"))
    g.u = r[0] if r else None

@app.context_processor
def inject():
    return {"u": g.u}

def login_required(role=None):
    def wrap(f):
        @wraps(f)
        def inner(*a, **k):
            if not g.u:
                return redirect(url_for("guest_login"))
            if role and g.u["role"] != role:
                abort(403)
            return f(*a, **k)
        return inner
    return wrap

def events(eid=None):
    rows = q("""SELECT e.*, u.name guest, b.amount budget, b.note,
      COALESCE((SELECT SUM(qty*price) FROM costs WHERE event_id=e.id),0) cost
      FROM events e JOIN users u ON u.id=e.guest_id LEFT JOIN budgets b ON b.event_id=e.id
      WHERE (?='manager' OR e.guest_id=?) ORDER BY e.date""", g.u["role"], g.u["id"])
    if eid is None:
        return rows
    for r in rows:
        if r["id"] == eid:
            return r
    abort(404)

def paginate(rows, key=None, opts=()):
    s, f = request.args.get("q", "").strip(), request.args.get("f", "")
    rows = [r for r in rows if s.lower() in " ".join(map(str, r.values())).lower() and (not f or r[key] == f)]
    n = max(1, math.ceil(len(rows) / 5))
    pg = min(max(request.args.get("page", 1, type=int), 1), n)
    return rows[(pg-1)*5:pg*5], dict(q=s, f=f, opts=opts, page=pg, pages=n)

def num(v):
    x = float(v)
    if not math.isfinite(x) or x < 0:
        raise ValueError
    return x

def reset_status(eid):
    q("UPDATE events SET status=CASE WHEN EXISTS(SELECT 1 FROM costs WHERE event_id=?) THEN 'Awaiting approval' ELSE 'Pending' END WHERE id=?", eid, eid)

@app.errorhandler(ValueError)
@app.errorhandler(sqlite3.IntegrityError)
def bad_input(_):
    flash("Check your entries: use positive numbers and unique names.")
    return redirect(request.url)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    f = request.form
    if request.method == "POST":
        if f["role"] not in ("guest", "manager") or (f["role"] == "manager" and f["code"] != MANAGER_CODE):
            flash("Invalid manager code.")
        else:
            q("INSERT INTO users(username,password,role,name,email,phone) VALUES(?,?,?,?,?,?)",
              f["username"].strip(), hashpw(f["password"]), f["role"], f["name"], f["email"], f["phone"])
            flash("Account created. Please log in.")
            return redirect(url_for(f["role"] + "_login"))
    return render_template("manager_guest_registration.html")

def do_login(role):
    if request.method == "POST":
        r = q("SELECT * FROM users WHERE username=? AND role=?", request.form["username"], role)
        if r and check_password_hash(r[0]["password"], request.form["password"]):
            session.clear()
            session["uid"] = r[0]["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.")
    return render_template(role + "_login.html")

@app.route("/manager/login", methods=["GET", "POST"])
def manager_login():
    return do_login("manager")

@app.route("/guest/login", methods=["GET", "POST"])
def guest_login():
    return do_login("guest")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    if request.method == "POST":
        f = request.form
        q("UPDATE users SET name=?,email=?,phone=? WHERE id=?", f["name"], f["email"], f["phone"], g.u["id"])
        if f["password"]:
            q("UPDATE users SET password=? WHERE id=?", hashpw(f["password"]), g.u["id"])
        flash("Profile saved.")
        return redirect(url_for("profile"))
    return render_template("profile.html")

@app.route("/dashboard")
@login_required()
def dashboard():
    ev = events()
    status, types = {}, {}
    for e in ev:
        status[e["status"]] = status.get(e["status"], 0) + 1
        types[e["type"]] = types.get(e["type"], 0) + 1
    return render_template("dashboard.html", ev=ev, status=status, types=types)

@app.route("/events")
@login_required()
def view_event():
    rows, p = paginate(events(), "status", ["Pending", "Awaiting approval", "Approved", "Changes requested"])
    items = {r["id"]: q("SELECT * FROM costs WHERE event_id=?", r["id"]) for r in rows}
    return render_template("view_event.html", rows=rows, p=p, items=items)

@app.route("/events/new", methods=["GET", "POST"])
@app.route("/events/<int:eid>/edit", methods=["GET", "POST"])
@login_required("guest")
def add_event(eid=None):
    e = events(eid) if eid else {}
    if request.method == "POST":
        f = request.form
        vals = (f["title"], f["type"], f["date"], f["venue"], int(num(f["people"])))
        if eid:
            q("UPDATE events SET title=?,type=?,date=?,venue=?,people=? WHERE id=?", *vals, eid)
            reset_status(eid)
        else:
            q("INSERT INTO events(title,type,date,venue,people,guest_id) VALUES(?,?,?,?,?,?)", *vals, g.u["id"])
        flash("Event saved.")
        return redirect(url_for("view_event"))
    return render_template("add_event.html", e=e)

@app.post("/events/<int:eid>/<action>")
@login_required("guest")
def event_action(eid, action):
    e = events(eid)
    if action == "delete":
        q("DELETE FROM events WHERE id=?", eid)
    elif action in ("approve", "reject") and e["status"] == "Awaiting approval":
        if abs(num(request.form["total"]) - e["cost"]) > 0.01:
            flash("The cost changed. Review the new total.")
        else:
            q("UPDATE events SET status=? WHERE id=?", "Approved" if action == "approve" else "Changes requested", eid)
    return redirect(url_for("view_event"))

@app.route("/budget", methods=["GET", "POST"])
@login_required("guest")
def add_budget():
    if request.method == "POST":
        f = request.form
        eid = events(int(f["event_id"]))["id"]
        q("INSERT OR REPLACE INTO budgets VALUES(?,?,?)", eid, num(f["amount"]), f["note"])
        flash("Budget saved.")
        return redirect(url_for("view_budgets"))
    return render_template("add_budget.html", ev=events())

@app.route("/budgets")
@login_required()
def view_budgets():
    ev = events()
    for e in ev:
        e["state"] = "Not set" if e["budget"] is None else "Over budget" if e["cost"] > e["budget"] else "Within budget"
    rows, p = paginate(ev, "state", ["Within budget", "Over budget", "Not set"])
    return render_template("view_budgets.html", rows=rows, p=p)

@app.route("/costs", methods=["GET", "POST"])
@login_required("manager")
def cost_management():
    if request.method == "POST":
        f = request.form
        a, i = f["action"], f.get("id")
        if a == "price":
            if i:
                q("UPDATE prices SET item=?,price=? WHERE id=?", f["item"], num(f["price"]), i)
            else:
                q("INSERT INTO prices(item,price) VALUES(?,?)", f["item"], num(f["price"]))
        elif a == "del_price":
            q("DELETE FROM prices WHERE id=?", i)
        elif a == "cost":
            eid = events(int(f["event_id"]))["id"]
            listed = q("SELECT price FROM prices WHERE item=?", f["item"])
            price = f["price"] or (listed[0]["price"] if listed else "")
            vals = (eid, f["item"], num(f["qty"]), num(price))
            if i:
                old = q("SELECT event_id FROM costs WHERE id=?", i)
                q("UPDATE costs SET event_id=?,item=?,qty=?,price=? WHERE id=?", *vals, i)
                for o in old:
                    reset_status(o["event_id"])
            else:
                q("INSERT INTO costs(event_id,item,qty,price) VALUES(?,?,?,?)", *vals)
            reset_status(eid)
        elif a == "del_cost":
            old = q("SELECT event_id FROM costs WHERE id=?", i)
            q("DELETE FROM costs WHERE id=?", i)
            for o in old:
                reset_status(o["event_id"])
        flash("Changes saved.")
        return redirect(url_for("cost_management"))
    prices = q("SELECT * FROM prices ORDER BY item")
    costs = q("SELECT c.*, e.title FROM costs c JOIN events e ON e.id=c.event_id ORDER BY c.id DESC")
    ep = next((x for x in prices if x["id"] == request.args.get("price_id", type=int)), {})
    ec = next((x for x in costs if x["id"] == request.args.get("cost_id", type=int)), {})
    rows, p = paginate(costs, "title", sorted({c["title"] for c in costs}))
    return render_template("cost_management.html", prices=prices, rows=rows, p=p, ep=ep, ec=ec, ev=events())

QUESTIONS = {"list": "Which events are there?", "next": "What is the next event?", "status": "What is the approval status?",
             "cost": "What is the total cost?", "budget": "What is the total budget?", "prices": "What are the current prices?"}

@app.route("/chatbot", methods=["GET", "POST"])
@login_required()
def chatbot():
    ev, answer = events(), []
    pick, eid = request.form.get("question"), request.form.get("event_id", type=int)
    if pick in QUESTIONS:
        sel = [events(eid)] if eid else ev
        if pick == "list":
            answer = [f"{e['title']} on {e['date']} at {e['venue']}" for e in sel]
        elif pick == "next":
            today = __import__("datetime").date.today().isoformat()
            answer = [f"{e['title']} on {e['date']}" for e in sel if e["date"] >= today][:1]
        elif pick == "status":
            answer = [f"{e['title']}: {e['status']}" for e in sel]
        elif pick in ("cost", "budget"):
            answer = [f"Total {pick}: ₹{sum(e[pick] or 0 for e in sel):,.2f}"]
        else:
            answer = [f"{x['item']}: ₹{x['price']:,.2f}" for x in q("SELECT * FROM prices")]
        answer = answer or ["No matching records."]
    return render_template("chatbot.html", questions=QUESTIONS, ev=ev, answer=answer, pick=pick, eid=eid)

init_db()
if __name__ == "__main__":
    app.run(debug=False)