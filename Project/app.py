import os
from math import ceil
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    abort,
    jsonify,
    session,
)
import db
from werkzeug.security import check_password_hash


app = Flask(__name__)


DEFAULT_PAGE_SIZE = int(os.environ.get("PAGE_SIZE", "25"))
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            next_url = request.path
            return redirect(url_for("login", next=next_url))
        return f(*args, **kwargs)

    return wrapper


@app.context_processor
def inject_current_user():
    return {
        "current_user_id": session.get("user_id"),
        "current_user_email": session.get("user_email"),
        "current_user_full_name": session.get("user_full_name"),
        "current_user_employee_id": session.get("employee_id"),
    }


# ---------- Аутентифікація ----------


@app.route("/login", methods=["GET", "POST"])
def login():
    # якщо вже залогінений – відправимо на таблицю
    if "user_id" in session and request.method == "GET":
        return redirect(url_for("tables"))

    error = None

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        user = db.get_app_user_by_email(email)

        if not user or not check_password_hash(user["password_hash"], password):
            error = "Invalid email or password"
        else:
            session.clear()
            session["user_id"] = user["user_id"]
            session["user_email"] = user["email"]
            session["employee_id"] = user.get("employee_id")
            session["user_full_name"] = user.get("full_name") or user["email"]

            next_url = request.args.get("next") or url_for("dashboard")
            return redirect(next_url)

    return render_template("login.html", error=error, active_page=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/tables")
@login_required
def tables():
    page_num = max(int(request.args.get("page", 1)), 1)
    page_size = min(max(int(request.args.get("page_size", DEFAULT_PAGE_SIZE)), 1), 200)
    q = (request.args.get("q") or "").strip() or None

    sort_by = request.args.get("sort", "full_name")
    sort_dir = request.args.get("dir", "asc")

    users, total = db.fetch_employees(
        page=page_num,
        page_size=page_size,
        q=q,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    pages_total = max(ceil(total / page_size), 1)

    # tables()
    return render_template(
        "tables.html",
        users=users,
        total=total,
        page_num=page_num,
        pages_total=pages_total,
        page_size=page_size,
        q=q or "",
        page="tables",
    )


@app.route("/dashboard")
@login_required
def dashboard():
    stats = db.get_dashboard_stats()
    return render_template(
        "dashboard.html",
        page="dashboard",
        stats=stats,
    )


@app.route("/profile/<string:employee_id>", endpoint="profile_detail")
@login_required
def profile_detail(employee_id: str):
    rec = db.fetch_employee(employee_id)
    if not rec:
        return abort(404, description="Employee not found")

    profile_data = {
        "employee_id": rec["employee_id"],
        "first_name": rec["first_name"],
        "last_name": rec["last_name"],
        "email": rec["email"],
        "phone": rec["phone"],
        "title": rec["title"],
        "title_level": rec["title_level"],
        "gender": rec["gender"],
        "birthday_date": (
            rec["birthday_date"].isoformat() if rec["birthday_date"] else None
        ),
        "country": rec["country"] or "",
        "city": rec["city"] or "",
        "postal_code": rec["postal_code"],
        "tax_id": rec["tax_id"],
        "is_active": rec["is_active"],
        "initials": (
            (rec["first_name"][:1] + rec["last_name"][:1]).upper()
            if rec["first_name"] and rec["last_name"]
            else "NA"
        ),
        "full_name": f"{rec['first_name']} {rec['last_name']}".strip(),
        "role": rec["title"],
        "location": ", ".join([p for p in [rec["city"], rec["country"]] if p]),
    }

    # profile_detail()
    return render_template("profile.html", profile=profile_data, page="profile")


@app.route("/api/employee/<string:employee_id>", methods=["POST"])
@login_required
def api_update_employee(employee_id: str):
    rec = db.fetch_employee(employee_id)
    if not rec:
        return jsonify({"ok": False, "error": "Employee not found"}), 404

    payload = request.get_json(silent=True) or {}

    if "birthday_date" in payload and (payload["birthday_date"] or "").strip() == "":
        payload["birthday_date"] = None

    updated = db.update_employee(employee_id, payload)
    return jsonify({"ok": True, "updated": updated})


@app.get("/api/employee/<string:employee_id>/compensation")
@login_required
def api_get_compensation(employee_id: str):
    if not db.fetch_employee(employee_id):
        return jsonify({"ok": False, "error": "Employee not found"}), 404
    comp = db.get_compensation(employee_id)
    return jsonify({"ok": True, "data": comp})


@app.post("/api/employee/<string:employee_id>/compensation")
@login_required
def api_upsert_compensation(employee_id: str):
    if not db.fetch_employee(employee_id):
        return jsonify({"ok": False, "error": "Employee not found"}), 404

    payload = request.get_json(silent=True) or {}

    def to_num(v):
        if v is None or str(v).strip() == "":
            return None
        try:
            return float(v)
        except Exception:
            return None

    base = to_num(payload.get("base_salary"))
    bonus = to_num(payload.get("bonus_amount"))

    db.upsert_compensation(employee_id, base, bonus)
    return jsonify({"ok": True})


@app.get("/api/termination_reasons")
@login_required
def api_termination_reasons():
    return jsonify({"ok": True, "data": db.get_termination_reasons()})


@app.post("/api/employee/<string:employee_id>/terminate")
@login_required
def api_terminate_employee(employee_id: str):
    emp = db.fetch_employee(employee_id)
    if not emp:
        return jsonify({"ok": False, "error": "Employee not found"}), 404

    payload = request.get_json(silent=True) or {}
    reason_id = payload.get("reason_id")
    term_date = payload.get("term_date")
    gdpr_req = bool(payload.get("gdpr_requested"))

    if reason_id is None or str(reason_id).strip() == "":
        return jsonify({"ok": False, "error": "reason_id is required"}), 400

    try:
        reason_id = int(reason_id)
    except ValueError:
        return jsonify({"ok": False, "error": "reason_id must be integer"}), 400

    reasons = db.get_termination_reasons()
    valid_ids = {r["id"] for r in reasons}
    if reason_id not in valid_ids:
        return jsonify({"ok": False, "error": "Unknown reason_id"}), 400

    if not term_date:
        return jsonify({"ok": False, "error": "term_date is required"}), 400

    termination_id = db.create_termination(
        employee_id=employee_id,
        term_date=term_date,
        reason_id=reason_id,
        gdpr_requested=gdpr_req,
    )
    return jsonify({"ok": True, "termination_id": termination_id})


@app.post("/api/employees")
@login_required
def api_create_employee():
    data = request.get_json(force=True) or {}

    required = [
        "first_name",
        "last_name",
        "email",
        "country",
        "title_id",
        "title_level_id",
    ]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return (
            jsonify({"ok": False, "error": "Missing fields: " + ", ".join(missing)}),
            400,
        )

    is_active = bool(data.get("is_active"))

    def to_num(x):
        if x in (None, "", "null"):
            return None
        try:
            return float(x)
        except Exception:
            return None

    base_salary = to_num(data.get("base_salary"))
    bonus_amount = to_num(data.get("bonus_amount"))

    try:
        employee_id = db.create_employee(
            first_name=data["first_name"].strip(),
            last_name=data["last_name"].strip(),
            email=data["email"].strip(),
            phone=data.get("phone"),
            title_id=int(data["title_id"]),
            title_level_id=int(data["title_level_id"]),
            gender_id=int(data["gender_id"]) if data.get("gender_id") else None,
            birthday_date=data.get("birthday_date"),
            country=data["country"],
            city=data.get("city"),
            postal_code=data.get("postal_code"),
            tax_id=data.get("tax_id"),
            is_active=is_active,
            base_salary=base_salary,
            bonus_amount=bonus_amount,
        )
    except Exception as e:
        app.logger.exception("Failed to create employee")
        return jsonify({"ok": False, "error": str(e)}), 500

    return jsonify({"ok": True, "employee_id": employee_id}), 201


@app.get("/api/countries")
@login_required
def api_countries():
    try:
        return jsonify({"ok": True, "data": db.get_countries()})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.get("/api/genders")
@login_required
def api_genders():
    try:
        return jsonify({"ok": True, "data": db.get_genders()})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.get("/api/titles")
@login_required
def api_titles():
    try:
        return jsonify({"ok": True, "data": db.get_titles()})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.get("/api/title-levels")
@login_required
def api_title_levels():
    try:
        return jsonify({"ok": True, "data": db.get_title_levels()})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/profile", endpoint="profile")
def profile_index():
    return redirect(url_for("tables"))


if __name__ == "__main__":
    app.run(debug=True)
