"""The same in Python: one organisation is checked, another one's record is opened."""

from __future__ import annotations

import pytest

from argus.scanner.api_routes import scan_api_routes


def found(tmp_path, files: dict[str, str]) -> list[str]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return [r for f in scan_api_routes(tmp_path) if f.detector == "api-routes:other-scope" for r in f.metadata["routes"]]


def indent(body: str, by: int = 4) -> str:
    return "\n".join(" " * by + line for line in body.strip("\n").split("\n"))


# --------------------------------------------------------------------------- #
# FastAPI
# --------------------------------------------------------------------------- #
GUARDS = """from typing import Annotated
from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session
from app.models import Member
from app.db import get_db

def get_current_user(token: str = Depends(oauth2)):
    return decode(token)

def require_member(org_id: int, user=Depends(get_current_user), db: Session = Depends(get_db)):
    member = db.query(Member).filter(Member.org_id == org_id, Member.user_id == user.id).first()
    if member is None:
        raise HTTPException(403)
    return member

OrgMember = Annotated[Member, Depends(require_member)]
"""
MODELS = """class Member(Base):
    id = Column(Integer)
    org_id = Column(Integer)
    user_id = Column(Integer)

class Invoice(Base):
    id = Column(Integer)
    org_id = Column(Integer)
"""
SERVICE = """from sqlalchemy import select
from app.models import Invoice

class InvoiceService:
    def __init__(self, db):
        self.db = db

    def one(self, invoice_id):
        return self.db.execute(select(Invoice).where(Invoice.id == invoice_id)).scalar_one_or_none()

    def one_of(self, org_id, invoice_id):
        query = select(Invoice).where(Invoice.id == invoice_id)
        if org_id:
            query = query.where(Invoice.org_id == org_id)
        return self.db.execute(query).scalar_one_or_none()
"""


def fastapi(body: str, member: str = "member=Depends(require_member)") -> dict[str, str]:
    return {"app/__init__.py": "", "app/guards.py": GUARDS, "app/models.py": MODELS, "app/service.py": SERVICE, "app/main.py": f"""from fastapi import APIRouter, Depends, FastAPI, HTTPException
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from app.db import get_db
from app.guards import OrgMember, get_current_user, require_member
from app.models import Invoice, Member
from app.service import InvoiceService

router = APIRouter(prefix="/orgs/{{org_id}}")

@router.delete("/invoices/{{invoice_id}}")
async def remove(org_id: int, invoice_id: int, {member}, db: Session = Depends(get_db)):
{indent(body)}

app = FastAPI()
app.include_router(router)
"""}


ONE = "invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()\n"
ROUTE = ["DELETE /invoices/{invoice_id}"]   # under the router's own prefix


@pytest.mark.parametrize("body", [
    "db.query(Invoice).filter(Invoice.id == invoice_id).delete()",
    ONE + "db.delete(invoice)",
    ONE + "if invoice is None:\n    raise HTTPException(404)\ndb.delete(invoice)",
    "invoice = db.get(Invoice, invoice_id)\ndb.delete(invoice)",
    "await db.execute(delete(Invoice).where(Invoice.id == invoice_id))",
    "await db.execute('DELETE FROM invoices WHERE id = $1', invoice_id)",
    "await db.invoices.delete_one({'_id': ObjectId(invoice_id)})",
    "invoice = InvoiceService(db).one(invoice_id)\ndb.delete(invoice)",
    # neither logging both nor writing the organisation compares anything
    ONE + "await log_activity(org_id, invoice_id)\ndb.delete(invoice)",
    ONE + "invoice.org_id = org_id\ndb.commit()",
])
def test_fastapi_record_picked_by_its_id_alone(tmp_path, body):
    assert found(tmp_path, fastapi(body)) == ROUTE


def test_fastapi_check_in_the_type_or_in_the_body(tmp_path):
    body = "db.query(Invoice).filter(Invoice.id == invoice_id).delete()"
    assert found(tmp_path / "a", fastapi(body, "member: OrgMember")) == ROUTE
    by_hand = "if not db.query(Member).filter(Member.org_id == org_id, Member.user_id == user.id).first():\n    raise HTTPException(403)\n"
    assert found(tmp_path / "b", fastapi(by_hand + body, "user=Depends(get_current_user)")) == ROUTE
    # nothing checks the organisation: not this check's business
    assert found(tmp_path / "c", fastapi(body, "user=Depends(get_current_user)")) == []


@pytest.mark.parametrize("body", [
    "db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.org_id == org_id).delete()",
    "db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.org_id == member.org_id).delete()",
    "db.query(Invoice).filter_by(id=invoice_id, org_id=org_id).delete()",
    ONE + "if invoice.org_id != org_id:\n    raise HTTPException(404)\ndb.delete(invoice)",
    ONE + "if invoice.org_id != member.org_id:\n    raise HTTPException(404)\ndb.delete(invoice)",
    "await db.execute('DELETE FROM invoices WHERE id = $1 AND org_id = $2', invoice_id, org_id)",
    "invoice = InvoiceService(db).one_of(org_id, invoice_id)\ndb.delete(invoice)",
    ONE + "assert_invoice_in(invoice_id, org_id)\ndb.delete(invoice)",
    ONE + "await check_invoice_access(member, invoice)\ndb.delete(invoice)",
    # conditions that are put together first
    "query = {'_id': ObjectId(invoice_id)}\nif org_id:\n    query['org_id'] = org_id\nawait db.invoices.delete_one(query)",
    "query = {'_id': ObjectId(invoice_id)}\nquery.update({'org_id': org_id})\nawait db.invoices.delete_one(query)",
    "wanted = [Invoice.id == invoice_id]\nwanted.append(Invoice.org_id == org_id)\ndb.query(Invoice).filter(*wanted).delete()",
    "wanted = [Invoice.id == invoice_id]\nwanted.append(Invoice.org_id == member.org_id)\ndb.query(Invoice).filter(*wanted).delete()",
    # the database itself is limited to the organisation
    "await set_tenant_context(db, org_id)\ndb.query(Invoice).filter(Invoice.id == invoice_id).delete()",
    # nobody can say what this does
    "await elsewhere(org_id, invoice_id)",
])
def test_fastapi_record_tied_to_the_organisation(tmp_path, body):
    assert found(tmp_path, fastapi(body)) == []


def test_fastapi_list_of_the_callers_own(tmp_path):
    """A user class that declares its columns still says who is asking."""
    files = fastapi("return db.query(Invoice).filter(Invoice.id == invoice_id, Invoice.user_id == user.id).all()", "member=Depends(require_member), user: User = Depends(get_current_user)")
    files["app/main.py"] = files["app/main.py"].replace("import Invoice, Member", "import Invoice, Member, User")
    files["app/models.py"] += "\nclass User(Base):\n    id = Column(Integer)\n"
    assert found(tmp_path, files) == []


# --------------------------------------------------------------------------- #
# Flask
# --------------------------------------------------------------------------- #
def flask(body: str, more: str = "", decorator: str = "@org_member\n") -> dict[str, str]:
    return {"app.py": f"""from functools import wraps
from flask import Flask, abort, g, request
from models import Invoice, Member

app = Flask(__name__)

def org_member(fn):
    @wraps(fn)
    def inner(org_id, *args, **kwargs):
        if not Member.query.filter_by(org_id=org_id, user_id=g.user.id).first():
            abort(403)
        return fn(org_id, *args, **kwargs)
    return inner
{more}
@app.route("/orgs/<int:org_id>/invoices/<int:invoice_id>", methods=["DELETE"])
{decorator}def remove(org_id, invoice_id):
{indent(body)}
"""}


BEFORE = """
@app.before_request
def member_only():
    org_id = request.view_args.get("org_id")
    if not Member.query.filter_by(org_id=org_id, user_id=g.user.id).first():
        abort(403)
"""


def test_flask(tmp_path):
    route = ["DELETE /orgs/<int:org_id>/invoices/<int:invoice_id>"]
    alone = "invoice = Invoice.query.get_or_404(invoice_id)\ndb.session.delete(invoice)"
    assert found(tmp_path / "a", flask(alone)) == route
    assert found(tmp_path / "b", flask(alone, BEFORE, "")) == route
    assert found(tmp_path / "c", flask("cursor.execute('DELETE FROM invoices WHERE id = %s', (invoice_id,))")) == route
    assert found(tmp_path / "d", flask("cursor.execute(f'DELETE FROM invoices WHERE id = {invoice_id} AND org_id = {org_id}')")) == []
    assert found(tmp_path / "e", flask("invoice = Invoice.query.filter_by(id=invoice_id, org_id=org_id).first_or_404()\ndb.session.delete(invoice)")) == []
    assert found(tmp_path / "f", flask("invoice = Invoice.query.get_or_404(invoice_id)\nif invoice.org_id != org_id:\n    abort(404)\ndb.session.delete(invoice)")) == []


# --------------------------------------------------------------------------- #
# Django
# --------------------------------------------------------------------------- #
def django(views: str, route: str) -> dict[str, str]:
    return {"shop/__init__.py": "", "shop/models.py": "from django.db import models\n\nclass Member(models.Model):\n    org = models.ForeignKey('Org', on_delete=models.CASCADE)\n\nclass Invoice(models.Model):\n    org = models.ForeignKey('Org', on_delete=models.CASCADE)\n",
            "shop/urls.py": f"from django.urls import path\nfrom . import views\nurlpatterns = [path('orgs/<int:org_id>/invoices/<int:pk>/', {route})]\n", "shop/views.py": views}


def test_django_function(tmp_path):
    view = """from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from .models import Invoice, Member

@login_required
def remove(request, org_id, pk):
    get_object_or_404(Member, org_id=org_id, user=request.user)
    get_object_or_404(Invoice, pk=pk).delete()
"""
    assert len(found(tmp_path / "a", django(view, "views.remove"))) == 1
    assert found(tmp_path / "b", django(view.replace("pk=pk)", "pk=pk, org_id=org_id)"), "views.remove")) == []
    assert found(tmp_path / "c", django(view.replace("pk=pk)", "pk=pk, org__member__user=request.user)"), "views.remove")) == []


REST = """from rest_framework import viewsets
from rest_framework.permissions import BasePermission
from .models import Invoice, Member

class IsMember(BasePermission):
    def has_permission(self, request, view):
        return Member.objects.filter(org_id=view.kwargs["org_id"], user=request.user).exists()

class InvoiceViewSet(viewsets.ModelViewSet):
    permission_classes = [IsMember]
    queryset = Invoice.objects.all()
"""
SCOPED = """
    def get_queryset(self):
        if not self.request.user.is_active:
            return Invoice.objects.none()
        return Invoice.objects.filter(org_id=self.kwargs["org_id"])
"""


def test_django_rest_framework(tmp_path):
    verbs = "views.InvoiceViewSet.as_view({'get': 'retrieve', 'delete': 'destroy'})"
    assert sorted(r.split()[0] for r in found(tmp_path / "a", django(REST, verbs))) == ["DELETE", "GET"]
    assert found(tmp_path / "b", django(REST + SCOPED, verbs)) == []
    # an action that no address opens isn't a hole
    assert [r.split()[0] for r in found(tmp_path / "c", django(REST, "views.InvoiceViewSet.as_view({'get': 'retrieve'})"))] == ["GET"]


@pytest.mark.parametrize("body", [
    "while True:\n    pass",
    "return (lambda *a, **k: [x async for x in a])(org_id, *[invoice_id])",
    "match invoice_id:\n    case {'a': [x, *_]}:\n        return x",
    "a = b = c = invoice_id\n(a, *b), c[0] = [[1, 2], 3]\ndel a",
    "def again(x):\n    return again(x)\nreturn again(invoice_id)",
    "return {**{'a': invoice_id}, 'b': f'{org_id!r:>{invoice_id}}'}",
])
def test_unusual_code_is_no_problem(tmp_path, body):
    assert found(tmp_path, fastapi(body)) == []
