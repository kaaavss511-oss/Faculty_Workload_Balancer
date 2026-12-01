# Faculty Workload Balancer

## Run locally

From this folder on Windows:

```powershell
python -m pip install -r requirements.txt
python server.py
```

Open `http://127.0.0.1:5000/`. On an empty database, the application shows the one-time Super Admin setup. Once that account is created, setup closes and cannot be reopened unless the database is intentionally removed.

Run the backend integration tests with:

```powershell
python -m unittest -v test_server
```

The SQLite database is created as `faculty_workload.sqlite3` in this folder. Set `FWB_DATABASE` to an absolute path to place it elsewhere. Set `FWB_PORT` to change the local port.

## Accounts and access

- There is no public signup. Super Admin creates department HOD accounts; each HOD creates faculty accounts.
- Initial and reset passwords require a password change at next login. Passwords are stored as Werkzeug password hashes; the initial password or newly generated reset password is shown once to the administrator, while an existing password cannot be retrieved.
- Sessions use an HttpOnly, SameSite=Lax cookie, expire after eight hours, and state-changing APIs require a CSRF token.
- HOD data and API operations are limited to that HOD's department. Shared faculty are visible for scheduling only after approval by their home HOD.
- Faculty can read only their own timetable and workload. Workload and schedule conflict checks include all departments within the selected semester.
- College-wide reporting and HOD account management are Super Admin-only.
- Courses and timetables are managed by year and semester; there is no section selection. Periods per day and a six- or seven-day working week are configurable. Generation respects course weekly hours, faculty workload and daily limits, expertise, and global time conflicts. Incomplete generations show missing course periods and eligible shared-faculty suggestions without replacing the saved timetable.
- Legacy section columns remain internal for compatibility with existing SQLite databases. Existing allocations migrate to Semester 1. College workload summaries use the higher semester workload rather than adding non-concurrent semesters.

For an HTTPS deployment, set `FWB_COOKIE_SECURE=true` and run the Flask application behind a production WSGI server and HTTPS reverse proxy. Do not expose Flask's development server directly to the internet.