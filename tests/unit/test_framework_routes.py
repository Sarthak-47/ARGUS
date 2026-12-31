"""Login and ownership checks in Django, NestJS and tRPC."""

from __future__ import annotations

from argus.scanner.api_routes import scan_api_routes


def scan(tmp_path, files: dict[str, str]) -> list[tuple[str, str, str]]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return sorted((f.detector.split(":")[1], f.file.rsplit("/", 1)[-1], f.evidence) for f in scan_api_routes(tmp_path))


# --------------------------------------------------------------------------- #
# Django
# --------------------------------------------------------------------------- #
MODELS = """from django.db import models
from django.conf import settings

class Note(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

class Tag(models.Model):
    name = models.CharField(max_length=20)
"""
URLS = """from django.urls import include, path
urlpatterns = [path("notes/", include("notes.urls"))]
"""
NOTE_URLS = """from django.urls import path
from . import views
urlpatterns = [
    path("add/", views.add),
    path("<int:pk>/remove/", views.remove),
    path("<int:pk>/mine/", views.mine),
    path("wipe/", views.wipe),
    path("tag/<int:pk>/", views.tag),
]
"""
VIEWS = """from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from .models import Note, Tag

@login_required
def add(request):
    Note.objects.create(owner=request.user, text=request.POST["text"])

@login_required
def remove(request, pk):
    get_object_or_404(Note, pk=pk).delete()

@login_required
def mine(request, pk):
    get_object_or_404(Note, pk=pk, owner=request.user).delete()

def wipe(request):
    Note.objects.all().delete()

@login_required
def tag(request, pk):
    get_object_or_404(Tag, pk=pk).delete()
"""
DJANGO = {"site/urls.py": URLS, "notes/__init__.py": "", "notes/urls.py": NOTE_URLS, "notes/views.py": VIEWS, "notes/models.py": MODELS}


def test_django_functions(tmp_path):
    # Tags belong to nobody, so nobody's record is at risk there.
    assert scan(tmp_path, DJANGO) == [
        ("no-login", "views.py", "POST /notes/wipe/"),
        ("no-owner", "views.py", "POST /notes/<int:pk>/remove/")]


def test_django_login_middleware(tmp_path):
    settings = 'MIDDLEWARE = ["django.contrib.auth.middleware.LoginRequiredMiddleware"]\n'
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {**DJANGO, "site/settings.py": settings})]


REST = """from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticated, AllowAny
from .models import Note

class OpenNotes(viewsets.ModelViewSet):
    permission_classes = [AllowAny]
    queryset = Note.objects.all()

class AnyNotes(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    queryset = Note.objects.all()

class MyNotes(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)

class GuardedNotes(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated, IsOwner]
    queryset = Note.objects.all()

class DefaultNotes(viewsets.ModelViewSet):
    queryset = Note.objects.all()
"""
REST_URLS = """from django.urls import include, path
from rest_framework.routers import DefaultRouter
from . import api
router = DefaultRouter()
router.register("open", api.OpenNotes)
router.register("any", api.AnyNotes)
router.register("my", api.MyNotes, basename="my")
router.register("guarded", api.GuardedNotes)
urlpatterns = [path("api/", include(router.urls))]
"""


def test_django_rest_framework(tmp_path):
    found = scan(tmp_path, {"notes/__init__.py": "", "notes/models.py": MODELS, "notes/api.py": REST, "notes/urls.py": REST_URLS})
    assert [(k, sorted({r.split()[1].split("/")[2] for r in e.split(", ")})) for k, _, e in found] == [("no-login", ["open"]), ("no-owner", ["any"])]


def test_django_rest_framework_default(tmp_path):
    files = {"notes/__init__.py": "", "notes/models.py": MODELS, "notes/api.py": REST,
             "notes/urls.py": REST_URLS.replace('router.register("open", api.OpenNotes)', 'router.register("default", api.DefaultNotes)')}
    assert "no-login" in [k for k, *_ in scan(tmp_path, files)]
    settings = 'REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}\n'
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {**files, "site/settings.py": settings})]


def test_django_class_from_an_unknown_package_is_left_out(tmp_path):
    views = "from vendor.views import Magic\nfrom .models import Note\n\nclass Wipe(Magic):\n    def post(self, request):\n        Note.objects.all().delete()\n"
    urls = "from django.urls import path\nfrom . import views\nurlpatterns = [path('wipe/', views.Wipe.as_view())]\n"
    assert scan(tmp_path, {"notes/__init__.py": "", "notes/models.py": MODELS, "notes/views.py": views, "notes/urls.py": urls}) == []


def _address(tmp_path, urls: str, notes: str = "from django.urls import path\nfrom . import views\nurlpatterns = [path('', views.remove)]\n") -> str:
    """Where Argus thinks the page is that deletes any note, when only the outer address holds the id."""
    files = {"notes/__init__.py": "", "notes/models.py": MODELS, "notes/views.py": VIEWS, "notes/urls.py": notes, "site/urls.py": urls}
    return ", ".join(e for k, _, e in scan(tmp_path, files) if k == "no-owner")


def test_django_nested_addresses_keep_their_first_part(tmp_path):
    head, tail = "from django.urls import include, path\n", "urlpatterns = [path('notes/<int:pk>/', include({}))]\n"
    for i, (more, given) in enumerate([
            ("from notes import urls as note_urls\n", "note_urls"), ("import notes.urls\n", "notes.urls"), ("import notes\n", "notes.urls"),
            ("import notes.urls as n\n", "n"), ("from notes.urls import urlpatterns as n\n", "n"), ("from notes import urls\n", "(urls, 'notes')"),
            ("from notes import views\n", "[path('', views.remove)]"), ("from notes import views\npages = [path('', views.remove)]\n", "pages")]):
        inline = "views" in more
        notes = "urlpatterns = []\n" if inline else None
        got = _address(tmp_path / str(i), head + more + tail.format(given), *([notes] if notes else []))
        assert got == "POST /notes/<int:pk>/", (more, given)


def test_django_lists_in_one_file_keep_their_own_address(tmp_path):
    urls = ("from django.urls import include, path\nfrom notes import views\n"
            "one = [path('gone/', views.remove)]\nother = [path('wipe/', views.wipe)]\n"
            "urlpatterns = [path('a/<int:pk>/', include(one)), path('b/', include([path('c/', include(other))]))]\n")
    files = {"notes/__init__.py": "", "notes/models.py": MODELS, "notes/views.py": VIEWS, "site/urls.py": urls}
    assert [(k, e) for k, _, e in scan(tmp_path, files)] == [("no-login", "POST /b/c/wipe/"), ("no-owner", "POST /a/<int:pk>/gone/")]


# --------------------------------------------------------------------------- #
# NestJS
# --------------------------------------------------------------------------- #
CONTROLLER = """import { Controller, Get, Post, Delete, Param, Body, UseGuards } from '@nestjs/common';
import { OrdersService } from './orders.service';

@Controller('orders')
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}

  @UseGuards(JwtAuthGuard)
  @Post()
  add(@CurrentUser() user: User, @Body() dto: OrderDto) { return this.orders.add(user.id, dto); }

  @UseGuards(JwtAuthGuard)
  @Delete(':id')
  remove(@Param('id') id: string): Promise<{ ok: boolean }> {
    return this.orders.remove(id);
  }

  @UseGuards(JwtAuthGuard)
  @Delete('mine/:id')
  mine(@CurrentUser() user: User, @Param('id') id: string) { return this.orders.removeMine(user.id, id); }

  @UseGuards(JwtAuthGuard, RolesGuard)
  @Delete('any/:id')
  any(@Param('id') id: string) { return this.orders.remove(id); }

  @Delete('all')
  clear() { return this.orders.clear(); }
}
"""
SERVICE = """import { Injectable } from '@nestjs/common';

@Injectable()
export class OrdersService {
  constructor(@InjectRepository(Order) private readonly orderRepository: Repository<Order>) {}
  async add(userId: string, dto: OrderDto) { return this.orderRepository.save({ ...dto, userId }); }
  async remove(id: string) { await this.orderRepository.delete(id); return { ok: true }; }
  async removeMine(userId: string, id: string) { return this.orderRepository.delete({ id, userId }); }
  async clear() { return this.orderRepository.delete({}); }
}
"""
NEST = {"src/orders.controller.ts": CONTROLLER, "src/orders.service.ts": SERVICE}


def test_nest_follows_the_service(tmp_path):
    assert scan(tmp_path, NEST) == [
        ("no-login", "orders.controller.ts", "DELETE /orders/all"),
        ("no-owner", "orders.controller.ts", "DELETE /orders/:id")]


def test_nest_guard_for_the_whole_app(tmp_path):
    module = "import { APP_GUARD } from '@nestjs/core';\nexport const p = [{ provide: APP_GUARD, useClass: JwtAuthGuard }];\n"
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {**NEST, "src/app.module.ts": module})]


def test_nest_rate_limit_is_not_a_login(tmp_path):
    module = "import { APP_GUARD } from '@nestjs/core';\nexport const p = [{ provide: APP_GUARD, useClass: ThrottlerGuard }];\n"
    assert "no-login" in [k for k, *_ in scan(tmp_path, {**NEST, "src/app.module.ts": module})]


def test_nest_middleware(tmp_path):
    module = ("import { Module } from '@nestjs/common';\nexport class AppModule { configure(consumer) {\n"
              "  consumer.apply(AuthMiddleware).forRoutes({ path: 'orders/all', method: RequestMethod.DELETE });\n} }\n")
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {**NEST, "src/app.module.ts": module})]


# --------------------------------------------------------------------------- #
# tRPC
# --------------------------------------------------------------------------- #
TRPC = """import { initTRPC, TRPCError } from '@trpc/server';
const t = initTRPC.create();
export const router = t.router;
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next();
});
"""
POSTS = """import { z } from 'zod';
import { router, publicProcedure, protectedProcedure } from './trpc';

export const postRouter = router({
  add: protectedProcedure.input(z.object({ title: z.string() })).mutation(({ ctx, input }) => {
    return ctx.db.post.create({ data: { ...input, userId: ctx.session.user.id } });
  }),
  remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(({ ctx, input }) => {
    return ctx.db.post.delete({ where: { id: input.id } });
  }),
  removeMine: protectedProcedure.input(z.object({ id: z.string() })).mutation(({ ctx, input }) => {
    return ctx.db.post.delete({ where: { id: input.id, userId: ctx.session.user.id } });
  }),
  clear: publicProcedure.mutation(({ ctx }) => {
    return ctx.db.post.deleteMany({});
  }),
  list: publicProcedure.query(({ ctx }) => ctx.db.post.findMany()),
});
"""


def test_trpc(tmp_path):
    assert scan(tmp_path, {"src/trpc.ts": TRPC, "src/post.ts": POSTS}) == [
        ("no-login", "post.ts", "MUTATION post.clear"),
        ("no-owner", "post.ts", "MUTATION post.remove")]


def test_trpc_procedure_from_elsewhere_is_left_out(tmp_path):
    assert scan(tmp_path, {"src/post.ts": "import '@trpc/server';\n" + POSTS}) == []


def test_nest_marker_for_the_kind_of_login_is_not_a_permission(tmp_path):
    marked = CONTROLLER.replace("  @UseGuards(JwtAuthGuard)\n  @Delete(':id')", "  @UseGuards(JwtAuthGuard)\n  @LoginKind('cookie')\n  @Delete(':id')")
    kind = "import { SetMetadata } from '@nestjs/common';\nexport const LoginKind = (kind: string) => SetMetadata('kind', kind);\n"
    rights = "import { SetMetadata } from '@nestjs/common';\nexport const LoginKind = (...roles: Role[]) => SetMetadata('roles', roles);\n"
    both = "export function LoginKind(kind: string) {\n  return applyDecorators(SetMetadata('kind', kind), UseGuards(JwtAuthGuard, TeamGuard));\n}\n"

    def owner(name, code):
        return [e for k, _, e in scan(tmp_path / name, {**NEST, "src/orders.controller.ts": marked, "src/kind.ts": code}) if k == "no-owner"]
    assert owner("kind", kind) == ["DELETE /orders/:id"]
    assert owner("rights", rights) == owner("both", both) == owner("unknown", "") == []


def test_trpc_procedure_made_by_a_function(tmp_path):
    base = """import { initTRPC, TRPCError } from '@trpc/server';
const t = initTRPC.context<Context>().create();
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next();
});
export const limited = (perMinute: number) => protectedProcedure.use(rateLimit(perMinute));
export function open(perMinute: number) { return publicProcedure.use(rateLimit(perMinute)); }
export const allowed = (permission: string) => {
  return protectedProcedure.use(async ({ ctx, next }) => { await checkPermission(ctx, permission); return next(); });
};
"""
    router = """import { allowed, limited, open } from '../trpc';
export const orderRouter = router({
  remove: limited(10).input(z.object({ id: z.string() })).mutation(({ ctx, input }) => ctx.db.order.delete({ where: { id: input.id } })),
  mine: limited(10).input(z.object({ id: z.string() })).mutation(({ ctx, input }) =>
    ctx.db.order.delete({ where: { id: input.id, userId: ctx.session.user.id } })),
  clear: open(10).mutation(({ ctx }) => ctx.db.order.deleteMany()),
  any: allowed("order.delete").input(z.object({ id: z.string() })).mutation(({ ctx, input }) => ctx.db.order.delete({ where: { id: input.id } })),
});
"""
    assert scan(tmp_path, {"src/trpc.ts": base, "src/routers/order.ts": router}) == [
        ("no-login", "order.ts", "MUTATION order.clear"), ("no-owner", "order.ts", "MUTATION order.remove")]
