# ProjectFlow

Python/FastAPI project management app with signup/login, SQL database persistence, project teams, task assignment, status tracking, dashboard metrics, and Admin/Member role-based access control.

## Features

- Cookie-based authentication with password hashing.
- REST APIs under `/api/*` plus browser pages.
- SQLAlchemy models for users, projects, memberships, and tasks.
- Admins can create projects, add team members, assign tasks, and delete tasks.
- Members can view project work and update their own assigned task status.
- Dashboard shows projects, total tasks, completed tasks, overdue tasks, and assigned work.

## Run Locally

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Open `http://127.0.0.1:8000`.

## Environment Variables

- `SECRET_KEY`: required in production for signing auth cookies.
- `DATABASE_URL`: defaults to local SQLite. On Railway, attach a PostgreSQL database and use Railway's provided `DATABASE_URL`; the app automatically maps Railway's `postgresql://` URL to SQLAlchemy's psycopg driver.
- `APP_ENV=production`: enables secure cookies for HTTPS deployments.

## Railway Deployment

1. Create a Railway project from this repository.
2. Add a PostgreSQL service.
3. Set `SECRET_KEY` to a strong random value.
4. Railway will use `railway.json` or `Procfile` to run:

```bash
uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}
```

The app also exposes `/health` for deployment health checks.
