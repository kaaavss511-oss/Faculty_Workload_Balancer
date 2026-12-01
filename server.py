import hashlib
import hmac
import os
import secrets
import sqlite3
import statistics
import time
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

from flask import Flask, abort, g, jsonify, redirect, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)
app.config.update(
    DATABASE=os.environ.get("FWB_DATABASE", str(ROOT / "faculty_workload.sqlite3")),
    DATABASE_READY=False,
    SESSION_COOKIE_NAME="fwb_session",
    SESSION_COOKIE_SECURE=os.environ.get("FWB_COOKIE_SECURE", "").lower() == "true",
    SESSION_TTL_SECONDS=60 * 60 * 8,
)

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS departments (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    email TEXT UNIQUE COLLATE NOCASE,
    role TEXT NOT NULL CHECK (role IN ('super_admin', 'hod', 'faculty')),
    department_id INTEGER REFERENCES departments(id) ON DELETE RESTRICT,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    created_at INTEGER NOT NULL,
    CHECK ((role = 'super_admin' AND department_id IS NULL) OR
           (role IN ('hod', 'faculty') AND department_id IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_hod_per_department
    ON users(department_id) WHERE role = 'hod';
CREATE TABLE IF NOT EXISTS faculty (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    home_department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE RESTRICT,
    max_workload INTEGER NOT NULL DEFAULT 16 CHECK (max_workload >= 0),
    expertise TEXT NOT NULL DEFAULT '',
    preferred_courses TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS courses (
    id INTEGER PRIMARY KEY,
    department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    course_type TEXT NOT NULL CHECK (course_type IN ('Theory', 'Lab')),
    hours_per_week INTEGER NOT NULL CHECK (hours_per_week BETWEEN 1 AND 40),
    year TEXT NOT NULL,
    semester TEXT NOT NULL DEFAULT '1' CHECK (semester IN ('1', '2')),
    section TEXT NOT NULL,
    UNIQUE(department_id, code)
);
CREATE TABLE IF NOT EXISTS allocations (
    id INTEGER PRIMARY KEY,
    department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
    course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    faculty_id INTEGER NOT NULL REFERENCES faculty(id) ON DELETE CASCADE,
    day TEXT NOT NULL CHECK (day IN ('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')),
    period INTEGER NOT NULL CHECK (period BETWEEN 1 AND 16),
    year TEXT NOT NULL,
    semester TEXT NOT NULL DEFAULT '1' CHECK (semester IN ('1', '2')),
    section TEXT NOT NULL,
    UNIQUE(faculty_id, semester, day, period),
    UNIQUE(department_id, year, semester, section, day, period)
);
CREATE TABLE IF NOT EXISTS faculty_shares (
    id INTEGER PRIMARY KEY,
    faculty_id INTEGER NOT NULL REFERENCES faculty(id) ON DELETE CASCADE,
    home_department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
    requesting_department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(faculty_id, requesting_department_id),
    CHECK (home_department_id <> requesting_department_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS app_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    period_count INTEGER NOT NULL DEFAULT 6 CHECK (period_count BETWEEN 1 AND 16),
    working_days INTEGER NOT NULL DEFAULT 6 CHECK (working_days IN (6, 7))
);
INSERT OR IGNORE INTO app_settings(id, period_count) VALUES (1, 6);
CREATE INDEX IF NOT EXISTS allocations_department_idx ON allocations(department_id);
CREATE INDEX IF NOT EXISTS allocations_faculty_idx ON allocations(faculty_id);
CREATE INDEX IF NOT EXISTS shares_requesting_idx ON faculty_shares(requesting_department_id, status);
"""

WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MAX_PERIODS_PER_FACULTY_DAY = 4
PAGE_ROLES = {
    "hod_dashboard.html": ("hod",),
    "faculty_manage.html": ("hod",),
    "manage_courses_allocations.html": ("hod",),
    "shared_faculty.html": ("hod",),
    "faculty_dashboard.html": ("faculty",),
    "super_admin_dashboard.html": ("super_admin",),
    "manage_hods.html": ("super_admin",),
    "college_status.html": ("super_admin",),
    "college_details.html": ("super_admin",),
}
PUBLIC_PAGES = {
    "loginpg.html",
    "role_selection.html",
    "setup.html",
    "change_password.html",
    "api.js",
    "admin.js",
    "shared.js",
}


def get_db():
    if "db" not in g:
        connection = sqlite3.connect(app.config["DATABASE"], timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def initialize_database():
    path = Path(app.config["DATABASE"])
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10)
    try:
        connection.executescript(SCHEMA)
        migrate_database(connection)
        connection.commit()
    finally:
        connection.close()


def migrate_database(connection):
    course_columns = {row[1] for row in connection.execute("PRAGMA table_info(courses)")}
    if "semester" not in course_columns:
        connection.execute(
            "ALTER TABLE courses ADD COLUMN semester TEXT NOT NULL DEFAULT '1' CHECK (semester IN ('1', '2'))"
        )

    setting_columns = {row[1] for row in connection.execute("PRAGMA table_info(app_settings)")}
    if "working_days" not in setting_columns:
        connection.execute(
            "ALTER TABLE app_settings ADD COLUMN working_days INTEGER NOT NULL DEFAULT 6 CHECK (working_days IN (6, 7))"
        )

    allocation_columns = {row[1] for row in connection.execute("PRAGMA table_info(allocations)")}
    if "semester" in allocation_columns:
        return

    connection.commit()
    connection.execute("PRAGMA foreign_keys = OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
            CREATE TABLE allocations_replacement (
                id INTEGER PRIMARY KEY,
                department_id INTEGER NOT NULL REFERENCES departments(id) ON DELETE CASCADE,
                course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
                faculty_id INTEGER NOT NULL REFERENCES faculty(id) ON DELETE CASCADE,
                day TEXT NOT NULL CHECK (day IN ('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')),
                period INTEGER NOT NULL CHECK (period BETWEEN 1 AND 16),
                year TEXT NOT NULL,
                semester TEXT NOT NULL DEFAULT '1' CHECK (semester IN ('1', '2')),
                section TEXT NOT NULL,
                UNIQUE(faculty_id, semester, day, period),
                UNIQUE(department_id, year, semester, section, day, period)
            )
            """
        )
        connection.execute(
            """
            INSERT INTO allocations_replacement(
                id, department_id, course_id, faculty_id, day, period, year, semester, section
            )
            SELECT id, department_id, course_id, faculty_id, day, period, year, '1', section
            FROM allocations
            """
        )
        connection.execute("DROP TABLE allocations")
        connection.execute("ALTER TABLE allocations_replacement RENAME TO allocations")
        connection.execute(
            "CREATE INDEX IF NOT EXISTS allocations_department_idx ON allocations(department_id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS allocations_faculty_idx ON allocations(faculty_id)"
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys = ON")
    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise sqlite3.IntegrityError("Allocation migration produced foreign-key violations.")


@contextmanager
def transaction():
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise


@app.teardown_appcontext
def close_db(error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()
    if error is not None:
        app.logger.debug("Request ended with an exception: %s", error)


def now():
    return int(time.time())


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def serialize_user(row):
    return {
        "id": row["id"],
        "login_id": row["login_id"],
        "name": row["name"],
        "email": row["email"],
        "role": row["role"],
        "department_id": row["department_id"],
        "department": row["department_name"],
        "must_change_password": bool(row["must_change_password"]),
    }


def user_query():
    return """
        SELECT users.*, departments.name AS department_name
        FROM users LEFT JOIN departments ON departments.id = users.department_id
    """


def get_user(user_id):
    return get_db().execute(user_query() + " WHERE users.id = ?", (user_id,)).fetchone()


def json_error(message, status):
    return jsonify({"error": message}), status


def require_auth(*roles, **options):
    allow_password_change = options.get("allow_password_change", False)
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return json_error("Authentication required.", 401)
            if roles and user["role"] not in roles:
                return json_error("This account cannot access that resource.", 403)
            if user["must_change_password"] and not allow_password_change and request.endpoint != "change_password":
                return json_error("Change the temporary password before continuing.", 403)
            return function(*args, **kwargs)
        return wrapped
    return decorate


def require_hod_department():
    department_id = g.current_user["department_id"]
    if department_id is None:
        abort(403, description="A department-scoped HOD account is required.")
    return department_id


def enforce_department_query(department_id):
    requested = request.args.get("department_id")
    if requested is None:
        return
    try:
        requested_id = int(requested)
    except ValueError:
        abort(400, description="Department ID must be an integer.")
    if requested_id != department_id:
        abort(403, description="HOD accounts cannot access another department's data.")


def request_data():
    if not request.is_json:
        abort(415, description="Send a JSON request body.")
    data = request.get_json()
    if not isinstance(data, dict):
        abort(400, description="The JSON body must be an object.")
    return data


def required_text(data, key, label=None, maximum=200):
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        abort(400, description=(label or key) + " is required.")
    value = value.strip()
    if len(value) > maximum:
        abort(400, description=(label or key) + " is too long.")
    return value


def required_semester(data, default="1"):
    value = data.get("semester", default)
    if value not in ("1", "2"):
        abort(400, description="Choose Semester 1 or Semester 2.")
    return value


def validate_password(password, minimum=10):
    if not isinstance(password, str) or len(password) < minimum or len(password) > 256:
        abort(400, description="Password must be between %s and 256 characters." % minimum)
    return password


def clean_email(value):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 254 or "@" not in value:
        abort(400, description="Enter a valid email address.")
    return value.strip().lower()


def dashboard_for(role):
    return {
        "super_admin": "/super_admin_dashboard.html",
        "hod": "/hod_dashboard.html",
        "faculty": "/faculty_dashboard.html",
    }[role]


def create_session(response, user_id):
    raw_token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    expires_at = now() + app.config["SESSION_TTL_SECONDS"]
    get_db().execute(
        "INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
        (token_digest(raw_token), user_id, csrf, expires_at, now()),
    )
    response.set_cookie(
        app.config["SESSION_COOKIE_NAME"],
        raw_token,
        max_age=app.config["SESSION_TTL_SECONDS"],
        httponly=True,
        secure=app.config["SESSION_COOKIE_SECURE"],
        samesite="Lax",
        path="/",
    )
    return csrf


def faculty_record(faculty_id):
    return get_db().execute(
        """
        SELECT faculty.id, faculty.user_id, faculty.home_department_id, faculty.max_workload,
               faculty.expertise, faculty.preferred_courses, users.login_id, users.name,
               users.email, departments.name AS home_department
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = faculty.home_department_id
        WHERE faculty.id = ?
        """,
        (faculty_id,),
    ).fetchone()


def faculty_payload(row, current_department_id=None, selected_semester=None):
    rows = get_db().execute(
        """
        SELECT semester, COUNT(*) AS load FROM allocations
        WHERE faculty_id = ? GROUP BY semester
        """,
        (row["id"],),
    ).fetchall()
    semester_loads = {str(item["semester"]): item["load"] for item in rows}
    if selected_semester is not None:
        load = semester_loads.get(selected_semester, 0)
    else:
        load = max(semester_loads.values()) if semester_loads else 0
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "facultyID": row["login_id"],
        "name": row["name"],
        "email": row["email"],
        "home_department_id": row["home_department_id"],
        "home_department": row["home_department"],
        "max_workload": row["max_workload"],
        "expertise": row["expertise"],
        "preferred_courses": row["preferred_courses"],
        "current_load": load,
        "semester_loads": {
            "1": semester_loads.get("1", 0),
            "2": semester_loads.get("2", 0),
        },
        "shared": current_department_id is not None and row["home_department_id"] != current_department_id,
    }


def can_department_use_faculty(faculty_id, department_id):
    row = get_db().execute(
        "SELECT home_department_id FROM faculty WHERE id = ?", (faculty_id,)
    ).fetchone()
    if row is None:
        return False
    if row["home_department_id"] == department_id:
        return True
    approved = get_db().execute(
        """
        SELECT 1 FROM faculty_shares
        WHERE faculty_id = ? AND requesting_department_id = ? AND status = 'approved'
        """,
        (faculty_id, department_id),
    ).fetchone()
    return approved is not None


def validate_schedule(items, department_id, replacing_year=None, replacing_semester=None):
    if not isinstance(items, list):
        abort(400, description="The schedule must be a list.")
    db = get_db()
    settings = db.execute(
        "SELECT period_count, working_days FROM app_settings WHERE id = 1"
    ).fetchone()
    period_count = settings["period_count"]
    allowed_days = WEEKDAYS[:settings["working_days"]]
    courses = {
        row["id"]: row
        for row in db.execute("SELECT * FROM courses WHERE department_id = ?", (department_id,)).fetchall()
    }
    collisions = set()
    year_slots = set()
    faculty_loads = {}
    course_loads = {}
    checked = []
    for item in items:
        if not isinstance(item, dict):
            abort(400, description="Each schedule item must be an object.")
        try:
            course_id = int(item.get("course_id"))
            faculty_id = int(item.get("faculty_id"))
            period = int(item.get("period"))
        except (TypeError, ValueError):
            abort(400, description="Each schedule item needs valid course, faculty, and period IDs.")
        day = item.get("day")
        course = courses.get(course_id)
        if course is None:
            abort(403, description="A course belongs to another department or does not exist.")
        if replacing_year is not None and (
            course["year"] != replacing_year or course["semester"] != replacing_semester
        ):
            abort(400, description="A term timetable can only contain courses from its selected year and semester.")
        if not can_department_use_faculty(faculty_id, department_id):
            abort(403, description="This faculty member is not approved for your department.")
        if day not in allowed_days or period < 1 or period > period_count:
            abort(400, description="A schedule item has an invalid day or period.")
        semester = course["semester"]
        slot = (faculty_id, semester, day, period)
        year_slot = (course["year"], semester, day, period)
        if slot in collisions:
            abort(409, description="A faculty member cannot teach two classes at the same time.")
        if year_slot in year_slots:
            abort(409, description="A year cannot have two classes at the same time.")
        collisions.add(slot)
        year_slots.add(year_slot)
        faculty_term = (faculty_id, semester)
        faculty_loads[faculty_term] = faculty_loads.get(faculty_term, 0) + 1
        course_loads[course_id] = course_loads.get(course_id, 0) + 1
        checked.append((course_id, faculty_id, day, period, course["year"], semester))

    for course_id, assigned_hours in course_loads.items():
        if assigned_hours > courses[course_id]["hours_per_week"]:
            abort(409, description="A course cannot be scheduled for more than its weekly hours.")

    for (faculty_id, semester), added_load in faculty_loads.items():
        faculty = faculty_record(faculty_id)
        if replacing_year is None:
            other_load = db.execute(
                """
                SELECT COUNT(*) AS n FROM allocations
                WHERE faculty_id = ? AND semester = ? AND department_id <> ?
                """,
                (faculty_id, semester, department_id),
            ).fetchone()["n"]
        else:
            other_load = db.execute(
                """
                SELECT COUNT(*) AS n FROM allocations
                WHERE faculty_id = ? AND semester = ?
                  AND (department_id <> ? OR (department_id = ? AND year <> ?))
                """,
                (faculty_id, semester, department_id, department_id, replacing_year),
            ).fetchone()["n"]
        total = other_load + added_load
        if faculty["max_workload"] > 0 and total > faculty["max_workload"]:
            abort(
                409,
                description="%s would exceed maximum workload (%s/%s hours across all departments)."
                % (faculty["name"], total, faculty["max_workload"]),
            )
    if replacing_year is None:
        existing = db.execute(
            "SELECT faculty_id, semester, day, period FROM allocations WHERE department_id <> ?",
            (department_id,),
        ).fetchall()
    else:
        existing = db.execute(
            """
            SELECT faculty_id, semester, day, period FROM allocations
            WHERE semester = ?
              AND (department_id <> ? OR (department_id = ? AND year <> ?))
            """,
            (replacing_semester, department_id, department_id, replacing_year),
        ).fetchall()
    reserved = {
        (row["faculty_id"], row["semester"], row["day"], row["period"])
        for row in existing
    }
    for row in checked:
        if (row[1], row[5], row[2], row[3]) in reserved:
            abort(409, description="A faculty member already has a class in another department at that time.")
    return checked


def replace_department_schedule(items, department_id):
    with transaction() as db:
        checked = validate_schedule(items, department_id)
        db.execute("DELETE FROM allocations WHERE department_id = ?", (department_id,))
        db.executemany(
            """
            INSERT INTO allocations(department_id, course_id, faculty_id, day, period, year, semester, section)
            VALUES (?, ?, ?, ?, ?, ?, ?, '')
            """,
            [
                (department_id, course_id, faculty_id, day, period, year, semester)
                for course_id, faculty_id, day, period, year, semester in checked
            ],
        )
    return len(checked)


def replace_term_schedule(items, department_id, year, semester):
    with transaction() as db:
        checked = validate_schedule(
            items, department_id, replacing_year=year, replacing_semester=semester
        )
        db.execute(
            "DELETE FROM allocations WHERE department_id = ? AND year = ? AND semester = ?",
            (department_id, year, semester),
        )
        db.executemany(
            """
            INSERT INTO allocations(department_id, course_id, faculty_id, day, period, year, semester, section)
            VALUES (?, ?, ?, ?, ?, ?, ?, '')
            """,
            [
                (department_id, course_id, faculty_id, day, period, row_year, row_semester)
                for course_id, faculty_id, day, period, row_year, row_semester in checked
            ],
        )
    return len(checked)


@app.before_request
def load_request_user():
    if not app.config["DATABASE_READY"]:
        initialize_database()
        app.config["DATABASE_READY"] = True

    g.current_user = None
    g.session_token_hash = None
    g.csrf_token = None
    raw_token = request.cookies.get(app.config["SESSION_COOKIE_NAME"])
    if raw_token:
        digest = token_digest(raw_token)
        session_row = get_db().execute(
            "SELECT * FROM sessions WHERE token_hash = ?", (digest,)
        ).fetchone()
        if session_row is not None:
            if session_row["expires_at"] <= now():
                get_db().execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))
            else:
                g.current_user = get_user(session_row["user_id"])
                g.session_token_hash = digest
                g.csrf_token = session_row["csrf_token"]

    if (
        request.path.startswith("/api/")
        and request.method in ("POST", "PUT", "PATCH", "DELETE")
        and request.path not in ("/api/auth/login", "/api/setup")
        and g.current_user is not None
    ):
        supplied = request.headers.get("X-CSRF-Token", "")
        if not g.csrf_token or not hmac.compare_digest(supplied, g.csrf_token):
            return json_error("Invalid or missing CSRF token.", 403)


@app.after_request
def protect_responses(response):
    if request.path.startswith("/api/") or request.path in PAGE_ROLES or request.path.endswith(".html"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
    return response


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(409)
@app.errorhandler(415)
def handle_http_error(error):
    description = getattr(error, "description", "Request failed.")
    if request.path.startswith("/api/"):
        return json_error(description, error.code)
    return description, error.code


@app.errorhandler(sqlite3.IntegrityError)
def handle_integrity_error(error):
    message = str(error).lower()
    if "unique" in message:
        return json_error("That ID, email, course code, or timetable slot is already in use.", 409)
    if "foreign key" in message:
        return json_error("This record is still referenced by related data.", 409)
    app.logger.exception("Database integrity error")
    return json_error("The request could not be saved.", 409)


@app.get("/")
def home():
    count = get_db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    if count == 0:
        return redirect("/setup.html")
    if g.current_user is None:
        return redirect("/role_selection.html")
    if g.current_user["must_change_password"]:
        return redirect("/change_password.html")
    return redirect(dashboard_for(g.current_user["role"]))


@app.get("/<path:page>")
def serve_page(page):
    if "/" in page or page.startswith("."):
        abort(404)
    count = get_db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    if page == "setup.html":
        if count:
            return redirect("/loginpg.html")
        return send_from_directory(str(ROOT), page)
    if page == "loginpg.html":
        if not count:
            return redirect("/setup.html")
        if g.current_user is not None:
            if g.current_user["must_change_password"]:
                return redirect("/change_password.html")
            return redirect(dashboard_for(g.current_user["role"]))
        return send_from_directory(str(ROOT), page)
    if page == "role_selection.html":
        if not count:
            return redirect("/setup.html")
        if g.current_user is not None:
            if g.current_user["must_change_password"]:
                return redirect("/change_password.html")
            return redirect(dashboard_for(g.current_user["role"]))
        return send_from_directory(str(ROOT), page)
    if page == "change_password.html":
        if g.current_user is None:
            return redirect("/loginpg.html")
        return send_from_directory(str(ROOT), page)
    if page in PAGE_ROLES:
        if g.current_user is None:
            return redirect("/loginpg.html?role=" + PAGE_ROLES[page][0])
        if g.current_user["must_change_password"]:
            return redirect("/change_password.html")
        if g.current_user["role"] not in PAGE_ROLES[page]:
            abort(403, description="Your account role cannot open this page.")
        return send_from_directory(str(ROOT), page)
    if page in PUBLIC_PAGES:
        return send_from_directory(str(ROOT), page)
    abort(404)


@app.get("/api/setup/status")
def setup_status():
    count = get_db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    return jsonify({"setup_required": count == 0})


@app.post("/api/setup")
def setup_super_admin():
    data = request_data()
    login_id = required_text(data, "login_id", "Super Admin ID", 80)
    name = required_text(data, "name", "Name", 120)
    email = clean_email(data.get("email"))
    password = validate_password(data.get("password"), minimum=12)
    with transaction() as db:
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return json_error("First-time setup has already been completed.", 409)
        cursor = db.execute(
            """
            INSERT INTO users(login_id, name, email, role, department_id, password_hash, created_at)
            VALUES (?, ?, ?, 'super_admin', NULL, ?, ?)
            """,
            (login_id, name, email, generate_password_hash(password), now()),
        )
        user_id = cursor.lastrowid
        response = jsonify({})
        csrf = create_session(response, user_id)
        response.set_data(jsonify({
            "user": serialize_user(get_user(user_id)),
            "redirect": "/super_admin_dashboard.html",
            "csrf_token": csrf,
        }).get_data())
    return response, 201


@app.post("/api/auth/login")
def login():
    data = request_data()
    login_id = required_text(data, "login_id", "ID", 80)
    password = validate_password(data.get("password"), minimum=1)
    selected_role = data.get("role")
    if selected_role not in ("super_admin", "hod", "faculty"):
        abort(400, description="Choose a valid login role.")
    row = get_db().execute(
        user_query() + " WHERE users.login_id = ? COLLATE NOCASE",
        (login_id,),
    ).fetchone()
    if row is None or row["role"] != selected_role or not check_password_hash(row["password_hash"], password):
        return json_error("The ID, password, or selected role is incorrect.", 401)
    response = jsonify({})
    with transaction():
        csrf = create_session(response, row["id"])
    response.set_data(jsonify({
        "user": serialize_user(row),
        "redirect": "/change_password.html" if row["must_change_password"] else dashboard_for(row["role"]),
        "csrf_token": csrf,
    }).get_data())
    return response


@app.get("/api/auth/me")
@require_auth(allow_password_change=True)
def auth_me():
    return jsonify({"user": serialize_user(g.current_user), "csrf_token": g.csrf_token})


@app.post("/api/auth/logout")
@require_auth(allow_password_change=True)
def logout():
    get_db().execute("DELETE FROM sessions WHERE token_hash = ?", (g.session_token_hash,))
    response = jsonify({"ok": True, "redirect": "/role_selection.html"})
    response.delete_cookie(app.config["SESSION_COOKIE_NAME"], path="/", httponly=True, samesite="Lax")
    return response


@app.post("/api/auth/change-password")
@require_auth()
def change_password():
    data = request_data()
    current_password = validate_password(data.get("current_password"), minimum=1)
    new_password = validate_password(data.get("new_password"), minimum=12)
    if current_password == new_password:
        abort(400, description="Choose a new password different from the current password.")
    row = get_db().execute("SELECT password_hash FROM users WHERE id = ?", (g.current_user["id"],)).fetchone()
    if not check_password_hash(row["password_hash"], current_password):
        return json_error("Current password is incorrect.", 400)
    with transaction() as db:
        db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
            (generate_password_hash(new_password), g.current_user["id"]),
        )
        db.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?",
            (g.current_user["id"], g.session_token_hash),
        )
    return jsonify({"ok": True, "redirect": dashboard_for(g.current_user["role"])})


@app.get("/api/settings")
@require_auth()
def get_settings():
    row = get_db().execute(
        "SELECT period_count, working_days FROM app_settings WHERE id = 1"
    ).fetchone()
    return jsonify({
        "period_count": row["period_count"],
        "working_days": row["working_days"],
    })


@app.put("/api/settings")
@require_auth("hod")
def update_settings():
    data = request_data()
    current = get_db().execute(
        "SELECT period_count, working_days FROM app_settings WHERE id = 1"
    ).fetchone()
    try:
        periods = int(data.get("period_count", current["period_count"]))
    except (TypeError, ValueError):
        abort(400, description="Period count must be an integer.")
    if periods < 1 or periods > 16:
        abort(400, description="Period count must be between 1 and 16.")
    try:
        working_days = int(data.get("working_days", current["working_days"]))
    except (TypeError, ValueError):
        abort(400, description="Working days must be 6 or 7.")
    if working_days not in (6, 7):
        abort(400, description="Working days must be 6 or 7.")
    if get_db().execute("SELECT 1 FROM allocations WHERE period > ? LIMIT 1", (periods,)).fetchone():
        abort(409, description="Remove allocations in the periods being removed before reducing the period count.")
    if working_days == 6 and get_db().execute(
        "SELECT 1 FROM allocations WHERE day = 'Sunday' LIMIT 1"
    ).fetchone():
        abort(409, description="Remove Sunday allocations before changing to a six-day week.")
    with transaction() as db:
        db.execute(
            "UPDATE app_settings SET period_count = ?, working_days = ? WHERE id = 1",
            (periods, working_days),
        )
    return jsonify({"period_count": periods, "working_days": working_days})


@app.get("/api/admin/hods")
@require_auth("super_admin")
def list_hods():
    rows = get_db().execute(
        user_query() + " WHERE users.role = 'hod' ORDER BY departments.name"
    ).fetchall()
    return jsonify({"hods": [serialize_user(row) for row in rows]})


@app.post("/api/admin/hods")
@require_auth("super_admin")
def create_hod():
    data = request_data()
    login_id = required_text(data, "login_id", "HOD ID", 80)
    name = required_text(data, "name", "Name", 120)
    department_name = required_text(data, "department", "Department", 120)
    email = clean_email(data.get("email"))
    password = validate_password(data.get("initial_password"))
    with transaction() as db:
        db.execute("INSERT OR IGNORE INTO departments(name, created_at) VALUES (?, ?)", (department_name, now()))
        department = db.execute("SELECT id FROM departments WHERE name = ? COLLATE NOCASE", (department_name,)).fetchone()
        cursor = db.execute(
            """
            INSERT INTO users(login_id, name, email, role, department_id, password_hash, must_change_password, created_at)
            VALUES (?, ?, ?, 'hod', ?, ?, 1, ?)
            """,
            (login_id, name, email, department["id"], generate_password_hash(password), now()),
        )
    return jsonify({"hod": serialize_user(get_user(cursor.lastrowid))}), 201


@app.put("/api/admin/hods/<int:user_id>")
@require_auth("super_admin")
def update_hod(user_id):
    row = get_user(user_id)
    if row is None or row["role"] != "hod":
        abort(404, description="HOD account not found.")
    data = request_data()
    login_id = required_text(data, "login_id", "HOD ID", 80)
    name = required_text(data, "name", "Name", 120)
    department_name = required_text(data, "department", "Department", 120)
    email = clean_email(data.get("email"))
    with transaction() as db:
        db.execute(
            "INSERT OR IGNORE INTO departments(name, created_at) VALUES (?, ?)",
            (department_name, now()),
        )
        department = db.execute(
            "SELECT id FROM departments WHERE name = ? COLLATE NOCASE",
            (department_name,),
        ).fetchone()
        conflict = db.execute(
            "SELECT 1 FROM users WHERE role = 'hod' AND department_id = ? AND id <> ?",
            (department["id"], user_id),
        ).fetchone()
        if conflict is not None:
            abort(409, description="That department already has an HOD account.")
        changed_department = department["id"] != row["department_id"]
        db.execute(
            """
            UPDATE users
            SET login_id = ?, name = ?, email = ?, department_id = ?
            WHERE id = ? AND role = 'hod'
            """,
            (login_id, name, email, department["id"], user_id),
        )
        if changed_department:
            db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return jsonify({"hod": serialize_user(get_user(user_id))})


@app.delete("/api/admin/hods/<int:user_id>")
@require_auth("super_admin")
def delete_hod(user_id):
    row = get_user(user_id)
    if row is None or row["role"] != "hod":
        abort(404, description="HOD account not found.")
    with transaction() as db:
        db.execute("DELETE FROM users WHERE id = ? AND role = 'hod'", (user_id,))
    return jsonify({"ok": True})


@app.post("/api/admin/users/<int:user_id>/reset-password")
@require_auth("super_admin")
def admin_reset_password(user_id):
    user = get_user(user_id)
    if user is None or user["role"] != "hod":
        abort(404, description="HOD account not found.")
    temporary = secrets.token_urlsafe(15)
    with transaction() as db:
        db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?",
            (generate_password_hash(temporary), user_id),
        )
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return jsonify({"temporary_password": temporary})


@app.get("/api/dashboard")
@require_auth("hod")
def hod_dashboard():
    department_id = require_hod_department()
    db = get_db()
    faculty_count = db.execute(
        "SELECT COUNT(*) AS n FROM faculty WHERE home_department_id = ?", (department_id,)
    ).fetchone()["n"]
    course_count = db.execute(
        "SELECT COUNT(*) AS n FROM courses WHERE department_id = ?", (department_id,)
    ).fetchone()["n"]
    loads = db.execute(
        """
        SELECT faculty.id, faculty.max_workload, COALESCE(MAX(semester_load.load), 0) AS load
        FROM faculty
        LEFT JOIN (
            SELECT faculty_id, semester, COUNT(*) AS load
            FROM allocations GROUP BY faculty_id, semester
        ) AS semester_load ON semester_load.faculty_id = faculty.id
        WHERE faculty.home_department_id = ? OR faculty.id IN (
            SELECT faculty_id FROM faculty_shares WHERE requesting_department_id = ? AND status = 'approved'
        )
        GROUP BY faculty.id
        """,
        (department_id, department_id),
    ).fetchall()
    values = [row["load"] for row in loads]
    average = sum(values) / len(values) if values else 0
    stdev = statistics.pstdev(values) if len(values) > 1 else 0
    fairness = round(max(0, min(1, 1 - stdev / max(average, 1))), 2)
    return jsonify({
        "faculty_count": faculty_count,
        "course_count": course_count,
        "average_workload": round(average, 1),
        "fairness_score": fairness,
    })


@app.get("/api/faculty")
@require_auth("hod")
def list_faculty():
    department_id = require_hod_department()
    enforce_department_query(department_id)
    selected_semester = request.args.get("semester")
    if selected_semester is not None and selected_semester not in ("1", "2"):
        abort(400, description="Choose Semester 1 or Semester 2.")
    rows = get_db().execute(
        """
        SELECT DISTINCT faculty.id, faculty.user_id, faculty.home_department_id, faculty.max_workload,
               faculty.expertise, faculty.preferred_courses, users.login_id, users.name, users.email,
               departments.name AS home_department
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = faculty.home_department_id
        LEFT JOIN faculty_shares ON faculty_shares.faculty_id = faculty.id
        WHERE faculty.home_department_id = ?
           OR (faculty_shares.requesting_department_id = ? AND faculty_shares.status = 'approved')
        ORDER BY users.name
        """,
        (department_id, department_id),
    ).fetchall()
    return jsonify({
        "faculty": [
            faculty_payload(row, department_id, selected_semester)
            for row in rows
        ]
    })


@app.post("/api/faculty")
@require_auth("hod")
def create_faculty():
    department_id = require_hod_department()
    data = request_data()
    login_id = required_text(data, "faculty_id", "Faculty ID", 80)
    name = required_text(data, "name", "Name", 120)
    email = clean_email(data.get("email"))
    password = validate_password(data.get("initial_password"))
    try:
        max_workload = int(data.get("max_workload", 16))
    except (TypeError, ValueError):
        abort(400, description="Maximum workload must be an integer.")
    if max_workload < 0 or max_workload > 100:
        abort(400, description="Maximum workload must be between 0 and 100.")
    expertise = data.get("expertise", "")
    preferred = data.get("preferred_courses", "")
    if not isinstance(expertise, str) or not isinstance(preferred, str):
        abort(400, description="Expertise and preferred courses must be text.")
    with transaction() as db:
        cursor = db.execute(
            """
            INSERT INTO users(login_id, name, email, role, department_id, password_hash, must_change_password, created_at)
            VALUES (?, ?, ?, 'faculty', ?, ?, 1, ?)
            """,
            (login_id, name, email, department_id, generate_password_hash(password), now()),
        )
        faculty_cursor = db.execute(
            """
            INSERT INTO faculty(user_id, home_department_id, max_workload, expertise, preferred_courses)
            VALUES (?, ?, ?, ?, ?)
            """,
            (cursor.lastrowid, department_id, max_workload, expertise.strip(), preferred.strip()),
        )
    return jsonify({"faculty": faculty_payload(faculty_record(faculty_cursor.lastrowid), department_id)}), 201


@app.put("/api/faculty/<int:faculty_id>")
@require_auth("hod")
def update_faculty(faculty_id):
    department_id = require_hod_department()
    row = faculty_record(faculty_id)
    if row is None:
        abort(404, description="Faculty member not found.")
    if row["home_department_id"] != department_id:
        abort(403, description="Shared faculty profiles can only be edited by their home department.")
    data = request_data()
    name = required_text(data, "name", "Name", 120)
    email = clean_email(data.get("email"))
    try:
        max_workload = int(data.get("max_workload", row["max_workload"]))
    except (TypeError, ValueError):
        abort(400, description="Maximum workload must be an integer.")
    if max_workload < 0 or max_workload > 100:
        abort(400, description="Maximum workload must be between 0 and 100.")
    assigned_load = get_db().execute(
        """
        SELECT COALESCE(MAX(semester_load), 0) AS n
        FROM (
            SELECT COUNT(*) AS semester_load
            FROM allocations WHERE faculty_id = ? GROUP BY semester
        )
        """,
        (faculty_id,),
    ).fetchone()["n"]
    if max_workload and assigned_load > max_workload:
        abort(409, description="Maximum workload cannot be lower than the faculty member's current cross-department load.")
    with transaction() as db:
        db.execute(
            "UPDATE users SET name = ?, email = ? WHERE id = ?",
            (name, email, row["user_id"]),
        )
        db.execute(
            "UPDATE faculty SET max_workload = ?, expertise = ?, preferred_courses = ? WHERE id = ?",
            (
                max_workload,
                str(data.get("expertise", row["expertise"])).strip(),
                str(data.get("preferred_courses", row["preferred_courses"])).strip(),
                faculty_id,
            ),
        )
    return jsonify({"faculty": faculty_payload(faculty_record(faculty_id), department_id)})


@app.delete("/api/faculty/<int:faculty_id>")
@require_auth("hod")
def delete_faculty(faculty_id):
    department_id = require_hod_department()
    row = faculty_record(faculty_id)
    if row is None:
        abort(404, description="Faculty member not found.")
    if row["home_department_id"] != department_id:
        abort(403, description="Shared faculty profiles cannot be deleted by a borrowing department.")
    with transaction() as db:
        db.execute("DELETE FROM users WHERE id = ?", (row["user_id"],))
    return jsonify({"ok": True})


@app.post("/api/faculty/<int:faculty_id>/reset-password")
@require_auth("hod")
def reset_faculty_password(faculty_id):
    department_id = require_hod_department()
    row = faculty_record(faculty_id)
    if row is None:
        abort(404, description="Faculty member not found.")
    if row["home_department_id"] != department_id:
        abort(403, description="Only the home department can reset this faculty password.")
    temporary = secrets.token_urlsafe(15)
    with transaction() as db:
        db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?",
            (generate_password_hash(temporary), row["user_id"]),
        )
        db.execute("DELETE FROM sessions WHERE user_id = ?", (row["user_id"],))
    return jsonify({"temporary_password": temporary})


@app.get("/api/courses")
@require_auth("hod")
def list_courses():
    department_id = require_hod_department()
    enforce_department_query(department_id)
    rows = get_db().execute(
        """
        SELECT id, department_id, code, name, course_type, hours_per_week, year, semester
        FROM courses WHERE department_id = ? ORDER BY year, semester, code
        """,
        (department_id,),
    ).fetchall()
    return jsonify({"courses": [dict(row) for row in rows]})


@app.post("/api/courses")
@require_auth("hod")
def create_course():
    department_id = require_hod_department()
    data = request_data()
    code = required_text(data, "code", "Subject code", 40).upper()
    name = required_text(data, "name", "Course name", 120)
    course_type = data.get("type")
    if course_type not in ("Theory", "Lab"):
        abort(400, description="Course type must be Theory or Lab.")
    try:
        hours = int(data.get("hours"))
    except (TypeError, ValueError):
        abort(400, description="Hours per week must be an integer.")
    if hours < 1 or hours > 40:
        abort(400, description="Hours per week must be between 1 and 40.")
    year = required_text(data, "year", "Year", 20)
    semester = required_semester(data)
    with transaction() as db:
        cursor = db.execute(
            """
            INSERT INTO courses(department_id, code, name, course_type, hours_per_week, year, semester, section)
            VALUES (?, ?, ?, ?, ?, ?, ?, '')
            """,
            (department_id, code, name, course_type, hours, year, semester),
        )
    row = get_db().execute(
        """
        SELECT id, department_id, code, name, course_type, hours_per_week, year, semester
        FROM courses WHERE id = ?
        """,
        (cursor.lastrowid,),
    ).fetchone()
    return jsonify({"course": dict(row)}), 201


@app.put("/api/courses/<int:course_id>")
@require_auth("hod")
def update_course(course_id):
    department_id = require_hod_department()
    row = get_db().execute(
        "SELECT * FROM courses WHERE id = ?", (course_id,)
    ).fetchone()
    if row is None:
        abort(404, description="Course not found.")
    if row["department_id"] != department_id:
        abort(403, description="HOD accounts cannot edit another department's course.")
    data = request_data()
    code = required_text(data, "code", "Subject code", 40).upper()
    name = required_text(data, "name", "Course name", 120)
    course_type = data.get("type")
    if course_type not in ("Theory", "Lab"):
        abort(400, description="Course type must be Theory or Lab.")
    try:
        hours = int(data.get("hours"))
    except (TypeError, ValueError):
        abort(400, description="Hours per week must be an integer.")
    if hours < 1 or hours > 40:
        abort(400, description="Hours per week must be between 1 and 40.")
    assigned_hours = get_db().execute(
        "SELECT COUNT(*) AS n FROM allocations WHERE course_id = ?", (course_id,)
    ).fetchone()["n"]
    if assigned_hours > hours:
        abort(409, description="Hours per week cannot be lower than the course's current timetable allocations.")
    year = required_text(data, "year", "Year", 20)
    semester = required_semester(data, row["semester"])
    if assigned_hours and (year != row["year"] or semester != row["semester"]):
        abort(
            409,
            description="Remove this course's timetable allocations before changing its year or semester.",
        )
    with transaction() as db:
        db.execute(
            """
            UPDATE courses
            SET code = ?, name = ?, course_type = ?, hours_per_week = ?, year = ?, semester = ?, section = ?
            WHERE id = ? AND department_id = ?
            """,
            (code, name, course_type, hours, year, semester, "", course_id, department_id),
        )
        db.execute(
            "UPDATE allocations SET year = ?, semester = ?, section = '' WHERE course_id = ?",
            (year, semester, course_id),
        )
    updated = get_db().execute(
        """
        SELECT id, department_id, code, name, course_type, hours_per_week, year, semester
        FROM courses WHERE id = ?
        """,
        (course_id,),
    ).fetchone()
    return jsonify({"course": dict(updated)})


@app.delete("/api/courses/<int:course_id>")
@require_auth("hod")
def delete_course(course_id):
    department_id = require_hod_department()
    course = get_db().execute("SELECT department_id FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None:
        abort(404, description="Course not found.")
    if course["department_id"] != department_id:
        abort(403, description="HOD accounts cannot delete another department's course.")
    with transaction() as db:
        cursor = db.execute(
            "DELETE FROM courses WHERE id = ? AND department_id = ?", (course_id, department_id)
        )
        if cursor.rowcount == 0:
            abort(404, description="Course not found.")
    return jsonify({"ok": True})


@app.get("/api/allocations")
@require_auth("hod")
def list_allocations():
    department_id = require_hod_department()
    enforce_department_query(department_id)
    query = """
        SELECT allocations.id, allocations.department_id, allocations.course_id, allocations.faculty_id,
               allocations.day, allocations.period, allocations.year, allocations.semester,
               courses.code AS course_code, courses.name AS course_name, users.name AS faculty_name,
               departments.name AS department_name
        FROM allocations
        JOIN courses ON courses.id = allocations.course_id
        JOIN faculty ON faculty.id = allocations.faculty_id
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = allocations.department_id
        WHERE allocations.department_id = ?
    """
    params = [department_id]
    year = request.args.get("year")
    if year is not None:
        query += " AND allocations.year = ?"
        params.append(year)
    semester = request.args.get("semester")
    if semester is not None:
        if semester not in ("1", "2"):
            abort(400, description="Choose Semester 1 or Semester 2.")
        query += " AND allocations.semester = ?"
        params.append(semester)
    rows = get_db().execute(query + " ORDER BY allocations.day, allocations.period", params).fetchall()
    return jsonify({"allocations": [dict(row) for row in rows]})


@app.put("/api/allocations")
@require_auth("hod")
def save_allocations():
    department_id = require_hod_department()
    data = request_data()
    year = data.get("year")
    semester = data.get("semester")
    if year is None and semester is None:
        count = replace_department_schedule(data.get("allocations"), department_id)
    else:
        year = required_text(data, "year", "Year", 20)
        if semester is None:
            semester = "1"
        if semester not in ("1", "2"):
            abort(400, description="Choose Semester 1 or Semester 2.")
        count = replace_term_schedule(data.get("allocations"), department_id, year, semester)
    return jsonify({"saved": count})


def normalize_terms(text):
    return set("".join(char.lower() if char.isalnum() else " " for char in text).split())


def expertise_score(person, course):
    course_text = course["code"] + " " + course["name"]
    terms = normalize_terms(course_text)
    expertise = normalize_terms(person["expertise"])
    preferences = [item.strip().lower() for item in person["preferred_courses"].split(",") if item.strip()]
    preferred = any(
        value == course["code"].lower()
        or value == course["name"].lower()
        or value in course_text.lower()
        for value in preferences
    )
    return (100 if preferred else 0) + (20 if terms.intersection(expertise) else 0)


def daily_period_cap(person, working_days):
    maximum = person["max_workload"]
    if maximum <= 0:
        return MAX_PERIODS_PER_FACULTY_DAY
    balanced_cap = (maximum + working_days - 1) // working_days
    return max(1, min(MAX_PERIODS_PER_FACULTY_DAY, balanced_cap))


def shared_faculty_suggestions(
    department_id, year, semester, courses, days, period_count,
    occupied, year_slots, faculty_day_counts
):
    db = get_db()
    people = db.execute(
        """
        SELECT faculty.id, faculty.max_workload, faculty.expertise, faculty.preferred_courses,
               users.name, users.login_id, departments.name AS home_department,
               faculty_shares.status AS request_status
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = faculty.home_department_id
        LEFT JOIN faculty_shares
          ON faculty_shares.faculty_id = faculty.id
         AND faculty_shares.requesting_department_id = ?
        WHERE faculty.home_department_id <> ?
        ORDER BY users.name
        """,
        (department_id, department_id),
    ).fetchall()
    suggestions = []
    for course in courses:
        candidates = []
        for person in people:
            if person["request_status"] == "approved":
                continue
            score = expertise_score(person, course)
            if score <= 0:
                continue
            load = db.execute(
                """
                SELECT COUNT(*) AS n FROM allocations
                WHERE faculty_id = ? AND semester = ?
                  AND (department_id <> ? OR (department_id = ? AND year <> ?))
                """,
                (person["id"], semester, department_id, department_id, year),
            ).fetchone()["n"]
            if person["max_workload"] and load >= person["max_workload"]:
                continue
            cap = daily_period_cap(person, len(days))
            free_slots = []
            for day in days:
                if faculty_day_counts.get((person["id"], day), 0) >= cap:
                    continue
                for period in range(1, period_count + 1):
                    faculty_slot = (person["id"], semester, day, period)
                    year_slot = (year, semester, day, period)
                    if faculty_slot not in occupied and year_slot not in year_slots:
                        free_slots.append({"day": day, "period": period})
            if not free_slots:
                continue
            ratio = load / float(
                person["max_workload"] or max(1, len(days) * period_count)
            )
            candidates.append((
                (-score, ratio, -len(free_slots), person["name"].lower()),
                {
                    "faculty_id": person["id"],
                    "name": person["name"],
                    "login_id": person["login_id"],
                    "home_department": person["home_department"],
                    "current_load": load,
                    "max_workload": person["max_workload"],
                    "request_status": person["request_status"],
                    "available_slots": free_slots[:3],
                },
            ))
        candidates.sort(key=lambda item: item[0])
        suggestions.append({
            "course_id": course["id"],
            "code": course["code"],
            "name": course["name"],
            "year": course["year"],
            "semester": course["semester"],
            "periods_needed": course["unassigned"],
            "candidates": [item[1] for item in candidates[:3]],
        })
    return suggestions


@app.post("/api/allocations/generate")
@require_auth("hod")
def generate_allocations():
    department_id = require_hod_department()
    db = get_db()
    data = request_data()
    year = required_text(data, "year", "Year", 20)
    semester = required_semester(data)
    courses = db.execute(
        """
        SELECT * FROM courses
        WHERE department_id = ? AND year = ? AND semester = ?
        ORDER BY hours_per_week DESC, code
        """,
        (department_id, year, semester),
    ).fetchall()
    if not courses:
        abort(400, description="Add courses for this year and semester before generating a timetable.")
    faculty_rows = db.execute(
        """
        SELECT DISTINCT faculty.*, users.name, departments.name AS home_department
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = faculty.home_department_id
        LEFT JOIN faculty_shares ON faculty_shares.faculty_id = faculty.id
        WHERE faculty.home_department_id = ?
           OR (faculty_shares.requesting_department_id = ? AND faculty_shares.status = 'approved')
        """,
        (department_id, department_id),
    ).fetchall()
    settings = db.execute(
        "SELECT period_count, working_days FROM app_settings WHERE id = 1"
    ).fetchone()
    period_count = settings["period_count"]
    days = WEEKDAYS[:settings["working_days"]]
    other_allocations = db.execute(
        """
        SELECT faculty_id, day, period FROM allocations
        WHERE semester = ?
          AND (department_id <> ? OR (department_id = ? AND year <> ?))
        """,
        (semester, department_id, department_id, year),
    ).fetchall()
    occupied = {
        (row["faculty_id"], semester, row["day"], row["period"])
        for row in other_allocations
    }
    faculty_day_counts = {}
    for row in other_allocations:
        key = (row["faculty_id"], row["day"])
        faculty_day_counts[key] = faculty_day_counts.get(key, 0) + 1
    other_loads = {
        row["faculty_id"]: row["n"]
        for row in db.execute(
            """
            SELECT faculty_id, COUNT(*) AS n FROM allocations
            WHERE semester = ?
              AND (department_id <> ? OR (department_id = ? AND year <> ?))
            GROUP BY faculty_id
            """,
            (semester, department_id, department_id, year),
        ).fetchall()
    }
    loads = {person["id"]: other_loads.get(person["id"], 0) for person in faculty_rows}
    year_slots = set()
    course_day_counts = {}
    cohort_day_counts = {}
    scheduled = []
    sessions = []
    for course in courses:
        for unused in range(course["hours_per_week"]):
            sessions.append(course)
    sessions.sort(
        key=lambda course: (
            sum(1 for person in faculty_rows if expertise_score(person, course) > 0),
            -course["hours_per_week"],
            course["code"],
        )
    )
    average_daily_sessions = max(
        1,
        min(
            MAX_PERIODS_PER_FACULTY_DAY,
            (len(sessions) + len(days) - 1) // len(days),
        ),
    )
    unassigned_by_course = {}

    for course in sessions:
        eligible = [
            person for person in faculty_rows
            if (not person["max_workload"] or loads[person["id"]] < person["max_workload"])
        ]
        options = []
        for person in eligible:
            cap = daily_period_cap(person, len(days))
            for day_index, day in enumerate(days):
                day_load = faculty_day_counts.get((person["id"], day), 0)
                if day_load >= cap:
                    continue
                cohort_load = cohort_day_counts.get((course["year"], semester, day), 0)
                course_day_load = course_day_counts.get((course["id"], day), 0)
                preferred_period = (
                    (day_index * average_daily_sessions + cohort_load) % period_count
                ) + 1
                for period in range(1, period_count + 1):
                    faculty_slot = (person["id"], semester, day, period)
                    year_slot = (course["year"], semester, day, period)
                    if faculty_slot in occupied or year_slot in year_slots:
                        continue
                    adjacent = int(
                        (person["id"], semester, day, period - 1) in occupied
                        or (person["id"], semester, day, period + 1) in occupied
                    )
                    period_distance = (period - preferred_period) % period_count
                    workload_ratio = loads[person["id"]] / float(
                        person["max_workload"] or max(1, len(days) * period_count)
                    )
                    score = (
                        adjacent,
                        -expertise_score(person, course),
                        workload_ratio,
                        day_load,
                        cohort_load,
                        course_day_load,
                        period_distance,
                        day_index,
                        period,
                    )
                    options.append((score, person, day, period, faculty_slot, year_slot))

        if not options:
            if faculty_rows and not eligible:
                reason = "max_workload"
            elif eligible and all(
                all(
                    faculty_day_counts.get((person["id"], day), 0)
                    >= daily_period_cap(person, len(days))
                    for day in days
                )
                for person in eligible
            ):
                reason = "daily_limit"
            elif not faculty_rows:
                reason = "no_faculty"
            else:
                reason = "time_conflict"
            missing = unassigned_by_course.setdefault(course["id"], {
                "id": course["id"],
                "code": course["code"],
                "name": course["name"],
                "year": course["year"],
                "semester": course["semester"],
                "unassigned": 0,
                "reasons": {},
            })
            missing["unassigned"] += 1
            missing["reasons"][reason] = missing["reasons"].get(reason, 0) + 1
            continue

        options.sort(key=lambda item: item[0])
        _, person, day, period, faculty_slot, year_slot = options[0]
        scheduled.append({
            "course_id": course["id"],
            "faculty_id": person["id"],
            "day": day,
            "period": period,
        })
        occupied.add(faculty_slot)
        year_slots.add(year_slot)
        loads[person["id"]] += 1
        faculty_day_key = (person["id"], day)
        faculty_day_counts[faculty_day_key] = faculty_day_counts.get(faculty_day_key, 0) + 1
        cohort_day_key = (course["year"], semester, day)
        cohort_day_counts[cohort_day_key] = cohort_day_counts.get(cohort_day_key, 0) + 1
        course_day_key = (course["id"], day)
        course_day_counts[course_day_key] = course_day_counts.get(course_day_key, 0) + 1

    unassigned_courses = list(unassigned_by_course.values())
    unassigned_periods = sum(item["unassigned"] for item in unassigned_courses)
    if unassigned_periods:
        suggestions = shared_faculty_suggestions(
            department_id, year, semester, unassigned_courses, days, period_count,
            occupied, year_slots, faculty_day_counts,
        )
        all_reasons = {
            reason
            for item in unassigned_courses
            for reason in item["reasons"]
        }
        summary_reason = next(iter(all_reasons)) if len(all_reasons) == 1 else "capacity_or_conflict"
        return jsonify({
            "complete": False,
            "saved": 0,
            "preview": scheduled,
            "unassigned_periods": unassigned_periods,
            "unassigned_courses": unassigned_courses,
            "reason": summary_reason,
            "shared_suggestions": suggestions,
            "message": "A complete schedule could not be generated; the existing timetable was not changed.",
        })

    try:
        count = replace_term_schedule(scheduled, department_id, year, semester)
    except sqlite3.IntegrityError:
        abort(409, description="A cross-department time conflict was detected. Existing timetable was not changed.")
    return jsonify({
        "complete": True,
        "saved": count,
        "unassigned_periods": 0,
        "unassigned_courses": [],
        "shared_suggestions": [],
        "message": "A valid semester timetable was generated and saved.",
    })


@app.get("/api/shares")
@require_auth("hod")
def list_shares():
    department_id = require_hod_department()
    rows = get_db().execute(
        """
        SELECT faculty_shares.*, users.login_id, users.name AS faculty_name,
               home.name AS home_department, requesting.name AS requesting_department
        FROM faculty_shares
        JOIN faculty ON faculty.id = faculty_shares.faculty_id
        JOIN users ON users.id = faculty.user_id
        JOIN departments AS home ON home.id = faculty_shares.home_department_id
        JOIN departments AS requesting ON requesting.id = faculty_shares.requesting_department_id
        WHERE faculty_shares.home_department_id = ? OR faculty_shares.requesting_department_id = ?
        ORDER BY faculty_shares.created_at DESC
        """,
        (department_id, department_id),
    ).fetchall()
    return jsonify({"requests": [dict(row) for row in rows]})


@app.get("/api/shares/eligible-faculty")
@require_auth("hod")
def eligible_shared_faculty():
    department_id = require_hod_department()
    rows = get_db().execute(
        """
        SELECT faculty.id, users.login_id, users.name, departments.name AS home_department
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments ON departments.id = faculty.home_department_id
        WHERE faculty.home_department_id <> ?
        ORDER BY departments.name, users.name
        """,
        (department_id,),
    ).fetchall()
    return jsonify({"faculty": [dict(row) for row in rows]})


@app.post("/api/shares")
@require_auth("hod")
def create_share_request():
    department_id = require_hod_department()
    data = request_data()
    try:
        faculty_id = int(data.get("faculty_id"))
    except (TypeError, ValueError):
        abort(400, description="Choose a valid faculty member.")
    faculty = faculty_record(faculty_id)
    if faculty is None:
        abort(404, description="Faculty member not found.")
    if faculty["home_department_id"] == department_id:
        abort(400, description="Faculty cannot be shared with their own home department.")
    existing = get_db().execute(
        "SELECT status FROM faculty_shares WHERE faculty_id = ? AND requesting_department_id = ?",
        (faculty_id, department_id),
    ).fetchone()
    if existing is not None and existing["status"] == "approved":
        abort(409, description="This faculty member is already approved for your department.")
    if existing is not None and existing["status"] == "pending":
        abort(409, description="A sharing request for this faculty member is already pending.")
    with transaction() as db:
        db.execute(
            """
            INSERT INTO faculty_shares(faculty_id, home_department_id, requesting_department_id, status, created_at, updated_at)
            VALUES (?, ?, ?, 'pending', ?, ?)
            ON CONFLICT(faculty_id, requesting_department_id)
            DO UPDATE SET status = 'pending', updated_at = excluded.updated_at
            """,
            (faculty_id, faculty["home_department_id"], department_id, now(), now()),
        )
    return jsonify({"ok": True, "status": "pending"}), 201


@app.post("/api/shares/<int:share_id>/decision")
@require_auth("hod")
def decide_share_request(share_id):
    department_id = require_hod_department()
    data = request_data()
    decision = data.get("decision")
    if decision not in ("approved", "rejected"):
        abort(400, description="Decision must be approved or rejected.")
    with transaction() as db:
        row = db.execute("SELECT * FROM faculty_shares WHERE id = ?", (share_id,)).fetchone()
        if row is None:
            abort(404, description="Sharing request not found.")
        if row["home_department_id"] != department_id:
            abort(403, description="Only the faculty member's home HOD can decide this request.")
        db.execute(
            "UPDATE faculty_shares SET status = ?, updated_at = ? WHERE id = ?",
            (decision, now(), share_id),
        )
    return jsonify({"ok": True, "status": decision})


@app.get("/api/me")
@require_auth("faculty")
def faculty_me():
    row = get_db().execute("SELECT id FROM faculty WHERE user_id = ?", (g.current_user["id"],)).fetchone()
    if row is None:
        abort(403, description="Faculty profile is not configured.")
    semester = request.args.get("semester", "1")
    if semester not in ("1", "2"):
        abort(400, description="Choose Semester 1 or Semester 2.")
    return faculty_timetable_response(row["id"], semester)


@app.get("/api/faculty/<int:faculty_id>/timetable")
@require_auth("faculty", "hod")
def faculty_timetable(faculty_id):
    row = faculty_record(faculty_id)
    if row is None:
        abort(404, description="Faculty member not found.")
    user = g.current_user
    if user["role"] == "faculty":
        own = get_db().execute("SELECT id FROM faculty WHERE user_id = ?", (user["id"],)).fetchone()
        if own is None or own["id"] != faculty_id:
            abort(403, description="Faculty accounts can only view their own workload and timetable.")
    elif row["home_department_id"] != user["department_id"] and not can_department_use_faculty(faculty_id, user["department_id"]):
        abort(403, description="This faculty member is outside your department and sharing permissions.")
    semester = request.args.get("semester", "1")
    if semester not in ("1", "2"):
        abort(400, description="Choose Semester 1 or Semester 2.")
    return faculty_timetable_response(faculty_id, semester)


def faculty_timetable_response(faculty_id, semester):
    db = get_db()
    row = faculty_record(faculty_id)
    schedules = db.execute(
        """
        SELECT allocations.day, allocations.period, allocations.year, allocations.semester,
               courses.code AS course_code, courses.name AS course_name,
               departments.id AS department_id, departments.name AS department_name
        FROM allocations
        JOIN courses ON courses.id = allocations.course_id
        JOIN departments ON departments.id = allocations.department_id
        WHERE allocations.faculty_id = ? AND allocations.semester = ?
        ORDER BY allocations.day, allocations.period
        """,
        (faculty_id, semester),
    ).fetchall()
    breakdown = db.execute(
        """
        SELECT departments.name AS department, COUNT(*) AS hours
        FROM allocations JOIN departments ON departments.id = allocations.department_id
        WHERE allocations.faculty_id = ? AND allocations.semester = ?
        GROUP BY departments.id ORDER BY departments.name
        """,
        (faculty_id, semester),
    ).fetchall()
    total = sum(item["hours"] for item in breakdown)
    limit = row["max_workload"]
    return jsonify({
        "faculty": {
            "id": row["id"],
            "facultyID": row["login_id"],
            "name": row["name"],
            "email": row["email"],
            "home_department": row["home_department"],
            "max_workload": limit,
        },
        "workload": {
            "total": total,
            "max": limit,
            "breakdown": [dict(item) for item in breakdown],
            "status": "overloaded" if limit and total > limit else "near_limit" if limit and total >= limit * 0.9 else "normal",
        },
        "timetable": [dict(item) for item in schedules],
        "period_count": db.execute("SELECT period_count FROM app_settings WHERE id = 1").fetchone()["period_count"],
        "working_days": db.execute("SELECT working_days FROM app_settings WHERE id = 1").fetchone()["working_days"],
        "semester": semester,
    })


def department_metrics(department_id, department_name):
    db = get_db()
    people = db.execute(
        """
        SELECT faculty.id, faculty.max_workload, COALESCE(MAX(semester_load.load), 0) AS load
        FROM faculty
        LEFT JOIN (
            SELECT faculty_id, semester, COUNT(*) AS load
            FROM allocations GROUP BY faculty_id, semester
        ) AS semester_load ON semester_load.faculty_id = faculty.id
        WHERE faculty.home_department_id = ?
        GROUP BY faculty.id
        """,
        (department_id,),
    ).fetchall()
    loads = [person["load"] for person in people]
    average = sum(loads) / len(loads) if loads else 0
    deviation = statistics.pstdev(loads) if len(loads) > 1 else 0
    fairness = round(max(0, min(1, 1 - deviation / max(average, 1))), 2)
    return {
        "department_id": department_id,
        "department": department_name,
        "faculty_count": len(people),
        "course_count": db.execute(
            "SELECT COUNT(*) AS n FROM courses WHERE department_id = ?", (department_id,)
        ).fetchone()["n"],
        "average_workload": round(average, 1),
        "fairness_score": fairness,
        "overloaded_count": sum(1 for person in people if person["max_workload"] and person["load"] > person["max_workload"]),
        "faculty": [
            {
                "id": person["id"],
                "name": faculty_record(person["id"])["name"],
                "facultyID": faculty_record(person["id"])["login_id"],
                "load": person["load"],
                "max_workload": person["max_workload"],
                "status": "overloaded" if person["max_workload"] and person["load"] > person["max_workload"]
                    else "near_limit" if person["max_workload"] and person["load"] >= person["max_workload"] * 0.9
                    else "normal",
            }
            for person in people
        ],
    }


@app.get("/api/admin/overview")
@require_auth("super_admin")
def admin_overview():
    db = get_db()
    departments = db.execute("SELECT id, name FROM departments ORDER BY name").fetchall()
    metrics = [department_metrics(row["id"], row["name"]) for row in departments]
    faculty_count = db.execute("SELECT COUNT(*) AS n FROM faculty").fetchone()["n"]
    course_count = db.execute("SELECT COUNT(*) AS n FROM courses").fetchone()["n"]
    all_loads = db.execute(
        """
        SELECT faculty.id, faculty.max_workload, COALESCE(MAX(semester_load.load), 0) AS load
        FROM faculty
        LEFT JOIN (
            SELECT faculty_id, semester, COUNT(*) AS load
            FROM allocations GROUP BY faculty_id, semester
        ) AS semester_load ON semester_load.faculty_id = faculty.id
        GROUP BY faculty.id
        """
    ).fetchall()
    values = [person["load"] for person in all_loads]
    average = sum(values) / len(values) if values else 0
    deviation = statistics.pstdev(values) if len(values) > 1 else 0
    fairness = round(max(0, min(1, 1 - deviation / max(average, 1))), 2)
    shared = db.execute(
        """
        SELECT faculty.id AS faculty_id, users.login_id, users.name,
               home.name AS home_department, GROUP_CONCAT(DISTINCT borrowing.name) AS shared_with,
               (SELECT COALESCE(MAX(term_load.load), 0) FROM (
                    SELECT COUNT(*) AS load FROM allocations AS borrowed
                    WHERE borrowed.faculty_id = faculty.id
                      AND borrowed.department_id = faculty_shares.requesting_department_id
                    GROUP BY borrowed.semester
                ) AS term_load) AS borrowed_hours,
               (SELECT COALESCE(MAX(term_load.load), 0) FROM (
                    SELECT COUNT(*) AS load FROM allocations AS all_allocations
                    WHERE all_allocations.faculty_id = faculty.id
                    GROUP BY all_allocations.semester
                ) AS term_load) AS total_load
        FROM faculty
        JOIN users ON users.id = faculty.user_id
        JOIN departments AS home ON home.id = faculty.home_department_id
        JOIN faculty_shares ON faculty_shares.faculty_id = faculty.id AND faculty_shares.status = 'approved'
        JOIN departments AS borrowing ON borrowing.id = faculty_shares.requesting_department_id
        GROUP BY faculty.id
        ORDER BY users.name
        """
    ).fetchall()
    return jsonify({
        "totals": {
            "faculty_count": faculty_count,
            "course_count": course_count,
            "average_workload": round(average, 1),
            "fairness_score": fairness,
            "overloaded_count": sum(1 for p in all_loads if p["max_workload"] and p["load"] > p["max_workload"]),
        },
        "departments": metrics,
        "shared_faculty": [dict(row) for row in shared],
    })


@app.get("/api/admin/details")
@require_auth("super_admin")
def admin_details():
    metric = request.args.get("metric")
    db = get_db()
    if metric == "faculty":
        rows = db.execute(
            """
            SELECT faculty.id, users.login_id, users.name, departments.name AS department,
                   faculty.max_workload, COALESCE(MAX(semester_load.load), 0) AS load
            FROM faculty JOIN users ON users.id = faculty.user_id
            JOIN departments ON departments.id = faculty.home_department_id
            LEFT JOIN (
                SELECT faculty_id, semester, COUNT(*) AS load
                FROM allocations GROUP BY faculty_id, semester
            ) AS semester_load ON semester_load.faculty_id = faculty.id
            GROUP BY faculty.id ORDER BY users.name
            """
        ).fetchall()
        return jsonify({"items": [dict(row) for row in rows]})
    if metric == "courses":
        rows = db.execute(
            """
            SELECT courses.id, courses.code, courses.name, courses.course_type, courses.hours_per_week,
                   courses.year, courses.semester, departments.name AS department
            FROM courses JOIN departments ON departments.id = courses.department_id
            ORDER BY departments.name, courses.year, courses.code
            """
        ).fetchall()
        return jsonify({"items": [dict(row) for row in rows]})
    if metric in ("workload", "fairness"):
        report = admin_overview().get_json()
        return jsonify({"items": report["departments"]})
    abort(400, description="Choose faculty, courses, workload, or fairness.")


def main():
    app.run(host=os.environ.get("FWB_HOST", "127.0.0.1"), port=int(os.environ.get("FWB_PORT", "5000")), debug=False)


if __name__ == "__main__":
    main()