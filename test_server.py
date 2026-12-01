import tempfile
import unittest
from pathlib import Path
import sqlite3

from server import app, migrate_database


class FacultyWorkloadSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["DATABASE"] = str(Path(self.temp_dir.name) / "test.sqlite3")
        app.config["DATABASE_READY"] = False
        self.super_client = app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def login(self, client, login_id, password, role):
        response = client.post(
            "/api/auth/login",
            json={"login_id": login_id, "password": password, "role": role},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()["csrf_token"]

    def change_temporary_password(self, client, csrf, initial, replacement):
        response = client.post(
            "/api/auth/change-password",
            json={"current_password": initial, "new_password": replacement},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        return client.get("/api/auth/me").get_json()["csrf_token"]

    def test_setup_login_department_sharing_and_workload_rules(self):
        status = self.super_client.get("/api/setup/status")
        self.assertTrue(status.get_json()["setup_required"])
        setup = self.super_client.post(
            "/api/setup",
            json={
                "login_id": "root-admin",
                "name": "Root Admin",
                "email": "root@example.test",
                "password": "Root-admin-password-123",
            },
        )
        self.assertEqual(setup.status_code, 201, setup.get_json())
        super_csrf = setup.get_json()["csrf_token"]
        connection = sqlite3.connect(app.config["DATABASE"])
        password_hash = connection.execute(
            "SELECT password_hash FROM users WHERE login_id = ?", ("root-admin",)
        ).fetchone()[0]
        connection.close()
        self.assertNotEqual(password_hash, "Root-admin-password-123")
        self.assertTrue(password_hash.startswith("scrypt:") or password_hash.startswith("pbkdf2:"))
        second_setup = self.super_client.post(
            "/api/setup",
            json={
                "login_id": "second-admin",
                "name": "Second Admin",
                "password": "Another-password-123",
            },
        )
        self.assertEqual(second_setup.status_code, 409)
        self.assertFalse(self.super_client.get("/api/setup/status").get_json()["setup_required"])
        self.assertEqual(self.super_client.get("/setup.html").status_code, 302)

        wrong_role = self.super_client.post(
            "/api/auth/login",
            json={"login_id": "root-admin", "password": "Root-admin-password-123", "role": "faculty"},
        )
        self.assertEqual(wrong_role.status_code, 401)

        created_hods = []
        for login_id, name, department in (
            ("hod-eng", "Engineering HOD", "Engineering"),
            ("hod-ai", "AI HOD", "AI"),
        ):
            response = self.super_client.post(
                "/api/admin/hods",
                json={
                    "login_id": login_id,
                    "name": name,
                    "department": department,
                    "email": login_id + "@example.test",
                    "initial_password": "temporary-hod-password",
                },
                headers={"X-CSRF-Token": super_csrf},
            )
            self.assertEqual(response.status_code, 201, response.get_json())
            created_hods.append(response.get_json()["hod"])

        hod_update = self.super_client.put(
            "/api/admin/hods/%s" % created_hods[0]["id"],
            json={
                "login_id": "hod-eng",
                "name": "Engineering HOD Updated",
                "email": "hod-eng-updated@example.test",
                "department": "Engineering",
            },
            headers={"X-CSRF-Token": super_csrf},
        )
        self.assertEqual(hod_update.status_code, 200, hod_update.get_json())
        self.assertEqual(hod_update.get_json()["hod"]["name"], "Engineering HOD Updated")
        duplicate_hod_department = self.super_client.put(
            "/api/admin/hods/%s" % created_hods[1]["id"],
            json={
                "login_id": "hod-ai",
                "name": "AI HOD",
                "email": "hod-ai@example.test",
                "department": "Engineering",
            },
            headers={"X-CSRF-Token": super_csrf},
        )
        self.assertEqual(duplicate_hod_department.status_code, 409)

        eng = app.test_client()
        eng_csrf = self.login(eng, "hod-eng", "temporary-hod-password", "hod")
        eng_csrf = self.change_temporary_password(
            eng, eng_csrf, "temporary-hod-password", "new-hod-password-123"
        )
        ai = app.test_client()
        ai_csrf = self.login(ai, "hod-ai", "temporary-hod-password", "hod")
        ai_csrf = self.change_temporary_password(
            ai, ai_csrf, "temporary-hod-password", "new-ai-password-123"
        )
        eng_department_id = eng.get("/api/auth/me").get_json()["user"]["department_id"]
        ai_department_id = ai.get("/api/auth/me").get_json()["user"]["department_id"]

        faculty_response = eng.post(
            "/api/faculty",
            json={
                "faculty_id": "FAC-ENG-1",
                "name": "Dr. Shared",
                "email": "shared@example.test",
                "initial_password": "temporary-faculty-password",
                "expertise": "Databases",
                "preferred_courses": "DB101",
                "max_workload": 2,
            },
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(faculty_response.status_code, 201, faculty_response.get_json())
        faculty_id = faculty_response.get_json()["faculty"]["id"]

        eng_course = eng.post(
            "/api/courses",
            json={"code": "ENG101", "name": "Engineering", "type": "Theory", "hours": 1, "year": "1"},
            headers={"X-CSRF-Token": eng_csrf},
        )
        eng_course_same_year = eng.post(
            "/api/courses",
            json={"code": "ENG102", "name": "Engineering Systems", "type": "Theory", "hours": 1, "year": "1"},
            headers={"X-CSRF-Token": eng_csrf},
        )
        eng_course_other_year = eng.post(
            "/api/courses",
            json={"code": "ENG201", "name": "Advanced Engineering", "type": "Theory", "hours": 1, "year": "2"},
            headers={"X-CSRF-Token": eng_csrf},
        )
        ai_course = ai.post(
            "/api/courses",
            json={"code": "DB101", "name": "Databases", "type": "Theory", "hours": 1, "year": "1"},
            headers={"X-CSRF-Token": ai_csrf},
        )
        ai_overload_course = ai.post(
            "/api/courses",
            json={"code": "DB102", "name": "Database Systems Lab", "type": "Lab", "hours": 3, "year": "2"},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(eng_course.status_code, 201)
        self.assertEqual(eng_course_same_year.status_code, 201)
        self.assertEqual(eng_course_other_year.status_code, 201)
        self.assertNotIn("section", eng_course.get_json()["course"])
        self.assertEqual(ai_course.status_code, 201)
        self.assertEqual(ai_overload_course.status_code, 201)
        eng_course_id = eng_course.get_json()["course"]["id"]
        eng_course_same_year_id = eng_course_same_year.get_json()["course"]["id"]
        eng_course_other_year_id = eng_course_other_year.get_json()["course"]["id"]
        ai_course_id = ai_course.get_json()["course"]["id"]
        self.assertNotIn("section", eng.get("/api/courses").get_json()["courses"][0])

        foreign_query = ai.get("/api/courses?department_id=%s" % eng_department_id)
        self.assertEqual(foreign_query.status_code, 403)
        foreign_edit = ai.put(
            "/api/courses/%s" % eng_course_id,
            json={"code": "ENG101", "name": "Changed", "type": "Theory", "hours": 1, "year": "1"},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(foreign_edit.status_code, 403)

        request_share = ai.post(
            "/api/shares",
            json={"faculty_id": faculty_id},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(request_share.status_code, 201, request_share.get_json())
        incoming = eng.get("/api/shares").get_json()["requests"]
        share_id = next(item["id"] for item in incoming if item["requesting_department"] == "AI")
        approved = eng.post(
            "/api/shares/%s/decision" % share_id,
            json={"decision": "approved"},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(approved.status_code, 200)
        shared_edit = ai.put(
            "/api/faculty/%s" % faculty_id,
            json={"name": "Unauthorized edit", "max_workload": 10},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(shared_edit.status_code, 403)
        shared_delete = ai.delete(
            "/api/faculty/%s" % faculty_id,
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(shared_delete.status_code, 403)

        eng_schedule = eng.put(
            "/api/allocations",
            json={"year": "1", "allocations": [{"course_id": eng_course_id, "faculty_id": faculty_id, "day": "Monday", "period": 1}]},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(eng_schedule.status_code, 200, eng_schedule.get_json())

        clash = ai.put(
            "/api/allocations",
            json={"allocations": [{"course_id": ai_course_id, "faculty_id": faculty_id, "day": "Monday", "period": 1}]},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(clash.status_code, 409)

        ai_schedule = ai.put(
            "/api/allocations",
            json={"allocations": [{"course_id": ai_course_id, "faculty_id": faculty_id, "day": "Tuesday", "period": 1}]},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(ai_schedule.status_code, 200, ai_schedule.get_json())
        lowered_limit = eng.put(
            "/api/faculty/%s" % faculty_id,
            json={"name": "Dr. Shared", "max_workload": 1, "expertise": "Databases"},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(lowered_limit.status_code, 409)
        ai_overload_course_id = ai_overload_course.get_json()["course"]["id"]
        over_limit = ai.put(
            "/api/allocations",
            json={"allocations": [
                {"course_id": ai_overload_course_id, "faculty_id": faculty_id, "day": "Wednesday", "period": 1},
                {"course_id": ai_overload_course_id, "faculty_id": faculty_id, "day": "Thursday", "period": 1},
            ]},
            headers={"X-CSRF-Token": ai_csrf},
        )
        self.assertEqual(over_limit.status_code, 409)
        self.assertEqual(len(ai.get("/api/allocations").get_json()["allocations"]), 1)

        faculty_client = app.test_client()
        faculty_csrf = self.login(
            faculty_client, "FAC-ENG-1", "temporary-faculty-password", "faculty"
        )
        faculty_csrf = self.change_temporary_password(
            faculty_client, faculty_csrf, "temporary-faculty-password", "new-faculty-password-123"
        )
        own_data = faculty_client.get("/api/me")
        self.assertEqual(own_data.status_code, 200, own_data.get_json())
        self.assertEqual(own_data.get_json()["workload"]["total"], 2)
        self.assertEqual(len(own_data.get_json()["workload"]["breakdown"]), 2)
        self.assertEqual(len(own_data.get_json()["timetable"]), 2)
        own_department = faculty_client.get("/api/faculty/%s/timetable" % faculty_id)
        self.assertEqual(own_department.status_code, 200)

        another_faculty = eng.post(
            "/api/faculty",
            json={
                "faculty_id": "FAC-ENG-2",
                "name": "Dr. Private",
                "initial_password": "temporary-faculty-password",
                "max_workload": 4,
            },
            headers={"X-CSRF-Token": eng_csrf},
        ).get_json()["faculty"]
        same_year_clash = eng.put(
            "/api/allocations",
            json={"year": "1", "allocations": [
                {"course_id": eng_course_id, "faculty_id": faculty_id, "day": "Monday", "period": 1},
                {"course_id": eng_course_same_year_id, "faculty_id": another_faculty["id"], "day": "Monday", "period": 1},
            ]},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(same_year_clash.status_code, 409)
        second_year_save = eng.put(
            "/api/allocations",
            json={"year": "2", "allocations": [
                {"course_id": eng_course_other_year_id, "faculty_id": another_faculty["id"], "day": "Wednesday", "period": 1},
            ]},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(second_year_save.status_code, 200, second_year_save.get_json())
        year_one_save = eng.put(
            "/api/allocations",
            json={"year": "1", "allocations": [
                {"course_id": eng_course_id, "faculty_id": faculty_id, "day": "Monday", "period": 1},
            ]},
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(year_one_save.status_code, 200, year_one_save.get_json())
        eng_allocations = eng.get("/api/allocations").get_json()["allocations"]
        self.assertEqual({item["year"] for item in eng_allocations}, {"1", "2"})
        self.assertNotIn("section", eng_allocations[0])
        cross_person = faculty_client.get("/api/faculty/%s/timetable" % another_faculty["id"])
        self.assertEqual(cross_person.status_code, 403)

        super_report = self.super_client.get("/api/admin/overview")
        self.assertEqual(super_report.status_code, 200, super_report.get_json())
        self.assertEqual(len(super_report.get_json()["departments"]), 2)
        self.assertEqual(len(super_report.get_json()["shared_faculty"]), 1)
        self.assertEqual(
            self.super_client.get("/api/admin/overview", headers={"X-CSRF-Token": super_csrf}).status_code,
            200,
        )
        self.assertEqual(ai.get("/api/admin/overview").status_code, 403)
        self.assertEqual(eng.get("/super_admin_dashboard.html").status_code, 403)
        anonymous = app.test_client()
        protected_page = anonymous.get("/hod_dashboard.html")
        self.assertEqual(protected_page.status_code, 302)
        self.assertIn("/loginpg.html?role=hod", protected_page.location)
        self.assertEqual(anonymous.get("/faculty_dashboard.html").status_code, 302)
        self.assertEqual(self.super_client.get("/api/admin/details?metric=fairness").status_code, 200)

        missing_csrf = eng.post("/api/shares", json={"faculty_id": faculty_id})
        self.assertEqual(missing_csrf.status_code, 403)
        reset = eng.post(
            "/api/faculty/%s/reset-password" % faculty_id,
            headers={"X-CSRF-Token": eng_csrf},
        )
        self.assertEqual(reset.status_code, 200, reset.get_json())
        self.assertGreaterEqual(len(reset.get_json()["temporary_password"]), 16)
        self.assertEqual(faculty_client.get("/api/me").status_code, 401)

        rejected_faculty_reset = self.super_client.post(
            "/api/admin/users/%s/reset-password" % another_faculty["user_id"],
            headers={"X-CSRF-Token": super_csrf},
        )
        self.assertEqual(rejected_faculty_reset.status_code, 404)
        hod_reset = self.super_client.post(
            "/api/admin/users/%s/reset-password" % created_hods[0]["id"],
            headers={"X-CSRF-Token": super_csrf},
        )
        self.assertEqual(hod_reset.status_code, 200, hod_reset.get_json())
        self.assertEqual(eng.get("/api/auth/me").status_code, 401)
        reset_hod_client = app.test_client()
        temporary_hod_password = hod_reset.get_json()["temporary_password"]
        reset_hod_client.post(
            "/api/auth/login",
            json={"login_id": "hod-eng", "password": temporary_hod_password, "role": "hod"},
        )

        deleted_hod = self.super_client.delete(
            "/api/admin/hods/%s" % created_hods[1]["id"],
            headers={"X-CSRF-Token": super_csrf},
        )
        self.assertEqual(deleted_hod.status_code, 200, deleted_hod.get_json())
        self.assertEqual(ai.get("/api/auth/me").status_code, 401)
        remaining_hods = self.super_client.get("/api/admin/hods").get_json()["hods"]
        self.assertEqual([item["id"] for item in remaining_hods], [created_hods[0]["id"]])


class AllocationGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        app.config["DATABASE"] = str(Path(self.temp_dir.name) / "generator.sqlite3")
        app.config["DATABASE_READY"] = False
        self.super_client = app.test_client()
        setup = self.super_client.post(
            "/api/setup",
            json={
                "login_id": "root-admin",
                "name": "Root Admin",
                "email": "root@example.test",
                "password": "Root-admin-password-123",
            },
        )
        self.assertEqual(setup.status_code, 201, setup.get_json())
        self.super_csrf = setup.get_json()["csrf_token"]

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_hod(self, login_id, department):
        response = self.super_client.post(
            "/api/admin/hods",
            json={
                "login_id": login_id,
                "name": department + " HOD",
                "department": department,
                "initial_password": "temporary-hod-password",
            },
            headers={"X-CSRF-Token": self.super_csrf},
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        client = app.test_client()
        login = client.post(
            "/api/auth/login",
            json={
                "login_id": login_id,
                "password": "temporary-hod-password",
                "role": "hod",
            },
        )
        self.assertEqual(login.status_code, 200, login.get_json())
        changed = client.post(
            "/api/auth/change-password",
            json={
                "current_password": "temporary-hod-password",
                "new_password": "new-hod-password-123",
            },
            headers={"X-CSRF-Token": login.get_json()["csrf_token"]},
        )
        self.assertEqual(changed.status_code, 200, changed.get_json())
        csrf = client.get("/api/auth/me").get_json()["csrf_token"]
        return client, csrf

    def add_faculty(self, client, csrf, faculty_id, workload, expertise=""):
        response = client.post(
            "/api/faculty",
            json={
                "faculty_id": faculty_id,
                "name": faculty_id,
                "initial_password": "temporary-faculty-password",
                "max_workload": workload,
                "expertise": expertise,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["faculty"]

    def add_course(self, client, csrf, code, name, hours, semester="1"):
        response = client.post(
            "/api/courses",
            json={
                "code": code,
                "name": name,
                "type": "Theory",
                "hours": hours,
                "year": "1",
                "semester": semester,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()["course"]

    def test_generator_uses_configured_days_and_periods_and_balances_daily_load(self):
        hod, csrf = self.create_hod("hod-eng", "Engineering")
        self.add_faculty(hod, csrf, "FAC-1", 18, "Mathematics")
        self.add_course(hod, csrf, "MATH101", "Mathematics", 18)
        settings = hod.put(
            "/api/settings",
            json={"period_count": 10, "working_days": 6},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(settings.status_code, 200, settings.get_json())

        generated = hod.post(
            "/api/allocations/generate",
            json={"year": "1", "semester": "1"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(generated.status_code, 200, generated.get_json())
        self.assertTrue(generated.get_json()["complete"])
        self.assertEqual(generated.get_json()["saved"], 18)

        allocations = hod.get("/api/allocations?year=1&semester=1").get_json()["allocations"]
        self.assertEqual(len(allocations), 18)
        self.assertEqual(
            {item["day"] for item in allocations},
            {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"},
        )
        self.assertTrue(any(item["period"] > 3 for item in allocations))
        per_day = {}
        for item in allocations:
            per_day[item["day"]] = per_day.get(item["day"], 0) + 1
        self.assertLessEqual(max(per_day.values()), 3)
        self.assertLessEqual(max(item["period"] for item in allocations), 10)

        seven_days = hod.put(
            "/api/settings",
            json={"working_days": 7},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(seven_days.status_code, 200, seven_days.get_json())
        generated_seven_days = hod.post(
            "/api/allocations/generate",
            json={"year": "1", "semester": "1"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertTrue(generated_seven_days.get_json()["complete"])
        allocations = hod.get("/api/allocations?year=1&semester=1").get_json()["allocations"]
        self.assertIn("Sunday", {item["day"] for item in allocations})

    def test_incomplete_generation_preserves_saved_term_and_suggests_shared_expertise(self):
        hod, csrf = self.create_hod("hod-eng", "Engineering")
        local = self.add_faculty(hod, csrf, "FAC-LOCAL", 6, "Database")
        course = self.add_course(hod, csrf, "DB100", "Database Systems", 20)
        saved = hod.put(
            "/api/allocations",
            json={
                "year": "1",
                "semester": "1",
                "allocations": [{
                    "course_id": course["id"],
                    "faculty_id": local["id"],
                    "day": "Monday",
                    "period": 1,
                }],
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(saved.status_code, 200, saved.get_json())
        term_change = hod.put(
            "/api/courses/%s" % course["id"],
            json={
                "code": course["code"],
                "name": course["name"],
                "type": "Theory",
                "hours": 20,
                "year": "1",
                "semester": "2",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(term_change.status_code, 409)
        other_hod, other_csrf = self.create_hod("hod-science", "Science")
        shared = self.add_faculty(other_hod, other_csrf, "FAC-SHARED", 16, "Database")

        generated = hod.post(
            "/api/allocations/generate",
            json={"year": "1", "semester": "1"},
            headers={"X-CSRF-Token": csrf},
        )
        result = generated.get_json()
        self.assertEqual(generated.status_code, 200, result)
        self.assertFalse(result["complete"])
        self.assertEqual(result["saved"], 0)
        self.assertEqual(result["unassigned_periods"], 14)
        self.assertEqual(result["reason"], "max_workload")
        suggestions = result["shared_suggestions"]
        self.assertEqual(suggestions[0]["candidates"][0]["faculty_id"], shared["id"])
        existing = hod.get("/api/allocations?year=1&semester=1").get_json()["allocations"]
        self.assertEqual(len(existing), 1)
        self.assertEqual(existing[0]["day"], "Monday")
        self.assertEqual(existing[0]["period"], 1)

        semester_two = self.add_course(hod, csrf, "DB200", "Database Seminar", 1, "2")
        other_term = hod.put(
            "/api/allocations",
            json={
                "year": "1",
                "semester": "2",
                "allocations": [{
                    "course_id": semester_two["id"],
                    "faculty_id": local["id"],
                    "day": "Monday",
                    "period": 1,
                }],
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(other_term.status_code, 200, other_term.get_json())


class AllocationMigrationTests(unittest.TestCase):
    def test_legacy_allocations_migrate_without_losing_rows(self):
        connection = sqlite3.connect(":memory:")
        connection.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE departments(id INTEGER PRIMARY KEY, name TEXT UNIQUE, created_at INTEGER);
            CREATE TABLE users(id INTEGER PRIMARY KEY);
            CREATE TABLE faculty(id INTEGER PRIMARY KEY);
            CREATE TABLE courses(
                id INTEGER PRIMARY KEY, department_id INTEGER, code TEXT, name TEXT,
                course_type TEXT, hours_per_week INTEGER, year TEXT, section TEXT
            );
            CREATE TABLE allocations(
                id INTEGER PRIMARY KEY, department_id INTEGER, course_id INTEGER, faculty_id INTEGER,
                day TEXT, period INTEGER, year TEXT, section TEXT,
                UNIQUE(faculty_id, day, period),
                UNIQUE(department_id, year, section, day, period)
            );
            CREATE TABLE app_settings(id INTEGER PRIMARY KEY, period_count INTEGER NOT NULL);
            INSERT INTO departments VALUES (1, 'Engineering', 1);
            INSERT INTO users VALUES (1);
            INSERT INTO faculty VALUES (1);
            INSERT INTO courses VALUES (1, 1, 'ENG101', 'Engineering', 'Theory', 1, '1', '');
            INSERT INTO allocations VALUES (9, 1, 1, 1, 'Monday', 1, '1', '');
            INSERT INTO app_settings VALUES (1, 6);
            """
        )
        migrate_database(connection)
        row = connection.execute(
            "SELECT id, course_id, faculty_id, day, period, year, semester FROM allocations"
        ).fetchone()
        self.assertEqual(row, (9, 1, 1, "Monday", 1, "1", "1"))
        settings = connection.execute(
            "SELECT period_count, working_days FROM app_settings WHERE id = 1"
        ).fetchone()
        self.assertEqual(settings, (6, 6))
        self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        connection.close()


if __name__ == "__main__":
    unittest.main()
