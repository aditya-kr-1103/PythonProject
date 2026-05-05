from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

from app.models import Role, TaskStatus


class SignupIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=140)
    description: str | None = Field(default=None, max_length=2000)


class ProjectUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=140)
    description: str | None = Field(default=None, max_length=2000)


class MemberIn(BaseModel):
    email: EmailStr
    role: Role = Role.member


class TaskIn(BaseModel):
    title: str = Field(min_length=2, max_length=180)
    description: str | None = Field(default=None, max_length=3000)
    assignee_id: int | None = None
    due_date: datetime | None = None


class TaskUpdateIn(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = Field(default=None, max_length=3000)
    assignee_id: int | None = None
    due_date: datetime | None = None
    status: TaskStatus | None = None
