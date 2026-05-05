from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.database import get_db
from app.models import Project, ProjectMember, Role, User
from app.security import read_session_token


def current_user_optional(request: Request, db: Session = Depends(get_db)) -> User | None:
    user_id = read_session_token(request.cookies.get(get_settings().session_cookie))
    if not user_id:
        return None
    return db.get(User, user_id)


def current_user(user: User | None = Depends(current_user_optional)) -> User:
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return user


def get_project_for_user(
    project_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Project:
    project = (
        db.query(Project)
        .options(selectinload(Project.members).selectinload(ProjectMember.user), selectinload(Project.tasks))
        .join(ProjectMember)
        .filter(Project.id == project_id, ProjectMember.user_id == user.id)
        .first()
    )
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project


def require_project_admin(project: Project, user: User, db: Session) -> ProjectMember:
    membership = (
        db.query(ProjectMember)
        .filter(ProjectMember.project_id == project.id, ProjectMember.user_id == user.id)
        .first()
    )
    if membership is None or membership.role != Role.admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return membership
