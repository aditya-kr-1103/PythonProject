from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.database import Base, engine, get_db
from app.dependencies import current_user, current_user_optional, get_project_for_user, require_project_admin
from app.models import Project, ProjectMember, Role, Task, TaskStatus, User
from app.schemas import LoginIn, MemberIn, ProjectIn, ProjectUpdateIn, SignupIn, TaskIn, TaskUpdateIn
from app.security import hash_password, make_session_token, verify_password


Base.metadata.create_all(bind=engine)

app = FastAPI(title="ProjectFlow", version="1.0.0")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")
settings = get_settings()


def wants_json(request: Request) -> bool:
    return request.url.path.startswith("/api/") or "application/json" in request.headers.get("accept", "")


def auth_redirect() -> RedirectResponse:
    return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)


def safe_redirect_url(value: str | None, fallback: str) -> str:
    if value and value.startswith("/") and not value.startswith("//"):
        return value
    return fallback


def set_auth_cookie(response: Response, user_id: int) -> None:
    response.set_cookie(
        settings.session_cookie,
        make_session_token(user_id),
        httponly=True,
        samesite="lax",
        secure=settings.secure_cookies,
        max_age=60 * 60 * 24 * 14,
    )


def parse_due_date(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def membership_for(project: Project, user_id: int) -> ProjectMember | None:
    return next((member for member in project.members if member.user_id == user_id), None)


def project_payload(project: Project) -> dict:
    tasks = list(project.tasks)
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "created_at": project.created_at,
        "task_count": len(tasks),
        "completed_task_count": sum(1 for task in tasks if task.status == TaskStatus.done),
        "members": [
            {
                "membership_id": member.id,
                "id": member.user.id,
                "name": member.user.name,
                "email": member.user.email,
                "role": member.role.value,
            }
            for member in project.members
        ],
    }


def task_payload(task: Task) -> dict:
    return {
        "id": task.id,
        "project_id": task.project_id,
        "title": task.title,
        "description": task.description,
        "status": task.status.value,
        "assignee": None
        if task.assignee is None
        else {"id": task.assignee.id, "name": task.assignee.name, "email": task.assignee.email},
        "due_date": task.due_date,
        "created_at": task.created_at,
    }


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if wants_json(request):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    if exc.status_code == status.HTTP_401_UNAUTHORIZED:
        return auth_redirect()
    return templates.TemplateResponse(
        "error.html",
        {"request": request, "status_code": exc.status_code, "detail": exc.detail, "user": None},
        status_code=exc.status_code,
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request, user: User | None = Depends(current_user_optional)):
    if user is None:
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(request: Request, user: User | None = Depends(current_user_optional)):
    if user:
        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse("auth.html", {"request": request, "mode": "signup", "error": None, "user": None})


@app.post("/signup")
def signup_form(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    try:
        data = SignupIn(name=name.strip(), email=email.strip().lower(), password=password)
    except ValidationError as exc:
        return templates.TemplateResponse("auth.html", {"request": request, "mode": "signup", "error": exc.errors()[0]["msg"], "user": None}, status_code=400)
    user = User(name=data.name, email=str(data.email), password_hash=hash_password(data.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return templates.TemplateResponse("auth.html", {"request": request, "mode": "signup", "error": "Email is already registered.", "user": None}, status_code=400)
    response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_auth_cookie(response, user.id)
    return response


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: User | None = Depends(current_user_optional)):
    if user:
        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse("auth.html", {"request": request, "mode": "login", "error": None, "user": None})


@app.post("/login")
def login_form(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    try:
        data = LoginIn(email=email.strip().lower(), password=password)
    except ValidationError as exc:
        return templates.TemplateResponse("auth.html", {"request": request, "mode": "login", "error": exc.errors()[0]["msg"], "user": None}, status_code=400)
    user = db.query(User).filter(func.lower(User.email) == str(data.email).lower()).first()
    if not user or not verify_password(data.password, user.password_hash):
        return templates.TemplateResponse("auth.html", {"request": request, "mode": "login", "error": "Invalid email or password.", "user": None}, status_code=400)
    response = RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_auth_cookie(response, user.id)
    return response


@app.post("/logout")
def logout():
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(settings.session_cookie)
    return response


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    projects = (
        db.query(Project)
        .options(selectinload(Project.members).selectinload(ProjectMember.user), selectinload(Project.tasks).selectinload(Task.assignee))
        .join(ProjectMember)
        .filter(ProjectMember.user_id == user.id)
        .order_by(Project.created_at.desc())
        .all()
    )
    project_ids = [project.id for project in projects]
    tasks_query = db.query(Task).options(selectinload(Task.project), selectinload(Task.assignee)).filter(Task.project_id.in_(project_ids)) if project_ids else db.query(Task).filter(False)
    assigned_tasks = tasks_query.filter(Task.assignee_id == user.id).order_by(Task.due_date.asc().nullslast()).all()
    now = datetime.now(timezone.utc)
    all_tasks = [task for project in projects for task in project.tasks]
    for project in projects:
        task_total = len(project.tasks)
        done_count = sum(1 for task in project.tasks if task.status == TaskStatus.done)
        project.done_task_count = done_count
        project.progress_percent = round((done_count / task_total) * 100) if task_total else 0
    stats = {
        "projects": len(projects),
        "tasks": len(all_tasks),
        "done": sum(1 for task in all_tasks if task.status == TaskStatus.done),
        "overdue": sum(1 for task in all_tasks if as_utc(task.due_date) and as_utc(task.due_date) < now and task.status != TaskStatus.done),
    }
    return templates.TemplateResponse(
        "dashboard.html",
        {"request": request, "user": user, "projects": projects, "assigned_tasks": assigned_tasks, "stats": stats, "statuses": list(TaskStatus), "now": now},
    )


@app.post("/projects")
def create_project_form(
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    try:
        data = ProjectIn(name=name.strip(), description=description.strip() or None)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.errors()[0]["msg"])
    project = Project(name=data.name, description=data.description, created_by_id=user.id)
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=Role.admin))
    db.commit()
    return RedirectResponse(f"/projects/{project.id}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/projects/{project_id}")
def update_project_form(
    project: Project = Depends(get_project_for_user),
    user: User = Depends(current_user),
    name: str = Form(...),
    description: str = Form(""),
    db: Session = Depends(get_db),
):
    require_project_admin(project, user, db)
    try:
        data = ProjectUpdateIn(name=name.strip(), description=description.strip() or None)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.errors()[0]["msg"])
    project.name = data.name or project.name
    project.description = data.description
    db.commit()
    return RedirectResponse(f"/projects/{project.id}?saved=project", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/projects/{project_id}/delete")
def delete_project_form(
    project: Project = Depends(get_project_for_user),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    require_project_admin(project, user, db)
    db.delete(project)
    db.commit()
    return RedirectResponse("/dashboard?deleted=project", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/projects/{project_id}", response_class=HTMLResponse)
def project_detail(request: Request, project: Project = Depends(get_project_for_user), user: User = Depends(current_user)):
    member = membership_for(project, user.id)
    ordered_tasks = sorted(project.tasks, key=lambda task: (task.status == TaskStatus.done, as_utc(task.due_date) or datetime.max.replace(tzinfo=timezone.utc)))
    task_total = len(project.tasks)
    task_summary = {
        "total": task_total,
        "todo": sum(1 for task in project.tasks if task.status == TaskStatus.todo),
        "in_progress": sum(1 for task in project.tasks if task.status == TaskStatus.in_progress),
        "done": sum(1 for task in project.tasks if task.status == TaskStatus.done),
        "progress": round((sum(1 for task in project.tasks if task.status == TaskStatus.done) / task_total) * 100) if task_total else 0,
    }
    return templates.TemplateResponse(
        "project.html",
        {
            "request": request,
            "user": user,
            "project": project,
            "membership": member,
            "tasks": ordered_tasks,
            "statuses": list(TaskStatus),
            "roles": list(Role),
            "saved": request.query_params.get("saved"),
            "task_summary": task_summary,
        },
    )


@app.post("/projects/{project_id}/members")
def add_member_form(
    project: Project = Depends(get_project_for_user),
    user: User = Depends(current_user),
    email: str = Form(...),
    role: Role = Form(Role.member),
    db: Session = Depends(get_db),
):
    require_project_admin(project, user, db)
    try:
        data = MemberIn(email=email.strip().lower(), role=role)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.errors()[0]["msg"])
    target = db.query(User).filter(func.lower(User.email) == str(data.email).lower()).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User must sign up before being added to a project.")
    existing = db.query(ProjectMember).filter(ProjectMember.project_id == project.id, ProjectMember.user_id == target.id).first()
    if existing:
        existing.role = data.role
    else:
        db.add(ProjectMember(project_id=project.id, user_id=target.id, role=data.role))
    db.commit()
    return RedirectResponse(f"/projects/{project.id}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/projects/{project_id}/members/{member_id}/delete")
def remove_member_form(
    member_id: int,
    project: Project = Depends(get_project_for_user),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    require_project_admin(project, user, db)
    membership = db.query(ProjectMember).filter(ProjectMember.project_id == project.id, ProjectMember.id == member_id).first()
    if membership is None:
        raise HTTPException(status_code=404, detail="Member not found")
    if membership.user_id == project.created_by_id:
        raise HTTPException(status_code=400, detail="Project owner cannot be removed.")
    db.delete(membership)
    db.commit()
    return RedirectResponse(f"/projects/{project.id}?saved=member", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/projects/{project_id}/tasks")
def create_task_form(
    project: Project = Depends(get_project_for_user),
    user: User = Depends(current_user),
    title: str = Form(...),
    description: str = Form(""),
    assignee_id: str = Form(""),
    due_date: str | None = Form(None),
    db: Session = Depends(get_db),
):
    require_project_admin(project, user, db)
    try:
        assignee = int(assignee_id) if assignee_id else None
        data = TaskIn(title=title.strip(), description=description.strip() or None, assignee_id=assignee, due_date=parse_due_date(due_date))
    except (ValidationError, ValueError) as exc:
        detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else "Invalid due date."
        raise HTTPException(status_code=400, detail=detail)
    if data.assignee_id and not membership_for(project, data.assignee_id):
        raise HTTPException(status_code=400, detail="Assignee must be a project member.")
    task = Task(project_id=project.id, title=data.title, description=data.description, assignee_id=data.assignee_id, due_date=data.due_date, created_by_id=user.id)
    db.add(task)
    db.commit()
    return RedirectResponse(f"/projects/{project.id}", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/tasks/{task_id}")
def update_task_form(
    task_id: int,
    title: str = Form(...),
    description: str = Form(""),
    assignee_id: str = Form(""),
    due_date: str | None = Form(None),
    status_value: TaskStatus = Form(..., alias="status"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    task = db.query(Task).options(selectinload(Task.project).selectinload(Project.members)).filter(Task.id == task_id).first()
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    require_project_admin(task.project, user, db)
    try:
        assignee = int(assignee_id) if assignee_id else None
        data = TaskUpdateIn(
            title=title.strip(),
            description=description.strip() or None,
            assignee_id=assignee,
            due_date=parse_due_date(due_date),
            status=status_value,
        )
    except (ValidationError, ValueError) as exc:
        detail = exc.errors()[0]["msg"] if isinstance(exc, ValidationError) else "Invalid due date."
        raise HTTPException(status_code=400, detail=detail)
    if data.assignee_id and not membership_for(task.project, data.assignee_id):
        raise HTTPException(status_code=400, detail="Assignee must be a project member.")
    task.title = data.title or task.title
    task.description = data.description
    task.assignee_id = data.assignee_id
    task.due_date = data.due_date
    task.status = data.status or task.status
    db.commit()
    return RedirectResponse(f"/projects/{task.project_id}?saved=task", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/tasks/{task_id}/status")
def update_task_status_form(
    task_id: int,
    status_value: TaskStatus = Form(..., alias="status"),
    next_url: str | None = Form(None, alias="next"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    task = db.query(Task).options(selectinload(Task.project).selectinload(Project.members)).filter(Task.id == task_id).first()
    if task is None or not membership_for(task.project, user.id):
        raise HTTPException(status_code=404, detail="Task not found")
    if task.assignee_id != user.id:
        require_project_admin(task.project, user, db)
    task.status = status_value
    db.commit()
    return RedirectResponse(safe_redirect_url(next_url, f"/projects/{task.project_id}"), status_code=status.HTTP_303_SEE_OTHER)


@app.post("/tasks/{task_id}/delete")
def delete_task_form(
    task_id: int,
    next_url: str | None = Form(None, alias="next"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    task = db.query(Task).options(selectinload(Task.project).selectinload(Project.members)).filter(Task.id == task_id).first()
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    require_project_admin(task.project, user, db)
    project_id = task.project_id
    db.delete(task)
    db.commit()
    return RedirectResponse(safe_redirect_url(next_url, f"/projects/{project_id}"), status_code=status.HTTP_303_SEE_OTHER)


@app.post("/api/auth/signup", status_code=201)
def api_signup(data: SignupIn, response: Response, db: Session = Depends(get_db)):
    user = User(name=data.name.strip(), email=str(data.email).lower(), password_hash=hash_password(data.password))
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Email is already registered.")
    set_auth_cookie(response, user.id)
    return {"id": user.id, "name": user.name, "email": user.email}


@app.post("/api/auth/login")
def api_login(data: LoginIn, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(func.lower(User.email) == str(data.email).lower()).first()
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=400, detail="Invalid email or password.")
    set_auth_cookie(response, user.id)
    return {"id": user.id, "name": user.name, "email": user.email}


@app.get("/api/projects")
def api_projects(user: User = Depends(current_user), db: Session = Depends(get_db)):
    projects = (
        db.query(Project)
        .options(selectinload(Project.members).selectinload(ProjectMember.user), selectinload(Project.tasks))
        .join(ProjectMember)
        .filter(ProjectMember.user_id == user.id)
        .all()
    )
    return [project_payload(project) for project in projects]


@app.post("/api/projects", status_code=201)
def api_create_project(data: ProjectIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    project = Project(name=data.name.strip(), description=data.description, created_by_id=user.id)
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=Role.admin))
    db.commit()
    db.refresh(project)
    return project_payload(project)


@app.patch("/api/projects/{project_id}")
def api_update_project(data: ProjectUpdateIn, project: Project = Depends(get_project_for_user), user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_project_admin(project, user, db)
    if data.name is not None:
        project.name = data.name.strip()
    if data.description is not None:
        project.description = data.description.strip() or None
    db.commit()
    db.refresh(project)
    return project_payload(project)


@app.delete("/api/projects/{project_id}", status_code=204)
def api_delete_project(project: Project = Depends(get_project_for_user), user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_project_admin(project, user, db)
    db.delete(project)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.post("/api/projects/{project_id}/members")
def api_add_member(data: MemberIn, project: Project = Depends(get_project_for_user), user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_project_admin(project, user, db)
    target = db.query(User).filter(func.lower(User.email) == str(data.email).lower()).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User must sign up before being added to a project.")
    membership = db.query(ProjectMember).filter(ProjectMember.project_id == project.id, ProjectMember.user_id == target.id).first()
    if membership:
        membership.role = data.role
    else:
        db.add(ProjectMember(project_id=project.id, user_id=target.id, role=data.role))
    db.commit()
    return {"detail": "Member saved"}


@app.delete("/api/projects/{project_id}/members/{member_id}", status_code=204)
def api_remove_member(member_id: int, project: Project = Depends(get_project_for_user), user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_project_admin(project, user, db)
    membership = db.query(ProjectMember).filter(ProjectMember.project_id == project.id, ProjectMember.id == member_id).first()
    if membership is None:
        raise HTTPException(status_code=404, detail="Member not found")
    if membership.user_id == project.created_by_id:
        raise HTTPException(status_code=400, detail="Project owner cannot be removed.")
    db.delete(membership)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/api/projects/{project_id}/tasks")
def api_tasks(project: Project = Depends(get_project_for_user), user: User = Depends(current_user)):
    return [task_payload(task) for task in project.tasks]


@app.post("/api/projects/{project_id}/tasks", status_code=201)
def api_create_task(data: TaskIn, project: Project = Depends(get_project_for_user), user: User = Depends(current_user), db: Session = Depends(get_db)):
    require_project_admin(project, user, db)
    if data.assignee_id and not membership_for(project, data.assignee_id):
        raise HTTPException(status_code=400, detail="Assignee must be a project member.")
    task = Task(project_id=project.id, title=data.title.strip(), description=data.description, assignee_id=data.assignee_id, due_date=data.due_date, created_by_id=user.id)
    db.add(task)
    db.commit()
    db.refresh(task)
    return task_payload(task)


@app.delete("/api/tasks/{task_id}", status_code=204)
def api_delete_task(task_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    task = db.query(Task).options(selectinload(Task.project).selectinload(Project.members)).filter(Task.id == task_id).first()
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")
    require_project_admin(task.project, user, db)
    db.delete(task)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.patch("/api/tasks/{task_id}")
def api_update_task(task_id: int, data: TaskUpdateIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    task = db.query(Task).options(selectinload(Task.project).selectinload(Project.members), selectinload(Task.assignee)).filter(Task.id == task_id).first()
    if task is None or not membership_for(task.project, user.id):
        raise HTTPException(status_code=404, detail="Task not found")
    if data.status is not None and data.status != task.status:
        if task.assignee_id != user.id:
            require_project_admin(task.project, user, db)
        task.status = data.status
    editable_fields = any(value is not None for value in [data.title, data.description, data.assignee_id, data.due_date])
    if editable_fields:
        require_project_admin(task.project, user, db)
        if data.assignee_id and not membership_for(task.project, data.assignee_id):
            raise HTTPException(status_code=400, detail="Assignee must be a project member.")
        if data.title is not None:
            task.title = data.title.strip()
        if data.description is not None:
            task.description = data.description
        if data.assignee_id is not None:
            task.assignee_id = data.assignee_id
        if data.due_date is not None:
            task.due_date = data.due_date
    db.commit()
    db.refresh(task)
    return task_payload(task)
