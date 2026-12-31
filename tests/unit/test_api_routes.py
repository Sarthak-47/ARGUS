"""Routes that don't check who is asking, or whose record it is: what stands out and what doesn't."""

from __future__ import annotations

import pytest

from argus.scanner.api_routes import scan_api_routes

LOGIN = "function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\n"
SAFE = ("router.delete('/notes/:id', requireAuth, async (req, res) => {\n"
        "  await prisma.note.delete({ where: { id: req.params.id, userId: req.user.id } }); });\n")


def scan(tmp_path, files: dict[str, str]) -> list[tuple[str, str, int]]:
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return [(f.detector.split(":")[1], f.file, f.line) for f in scan_api_routes(tmp_path)]


# ---- Express -------------------------------------------------------------- #
def test_express_route_without_login(tmp_path):
    bad = "router.post('/notes', async (req, res) => { await prisma.note.create({ data: req.body }); });\n"
    assert scan(tmp_path, {"notes.js": LOGIN + SAFE + bad}) == [("no-login", "notes.js", 4)]


def test_express_route_without_owner(tmp_path):
    bad = ("router.delete('/notes/:id', requireAuth, async (req, res) => {\n"
           "  await prisma.note.delete({ where: { id: req.params.id } }); });\n")
    assert scan(tmp_path, {"notes.js": LOGIN + SAFE + bad}) == [("no-owner", "notes.js", 4)]


@pytest.mark.parametrize("before", [
    "router.use(requireAuth);\n",
    "app.use(requireAuth);\n",
    "app.use('/notes', requireAuth);\n",
])
def test_express_guard_added_before_the_route(tmp_path, before):
    route = "router.post('/notes', async (req, res) => { await prisma.note.create({ data: req.body }); });\n"
    assert scan(tmp_path, {"notes.js": LOGIN + SAFE + before + route}) == []


@pytest.mark.parametrize("route", [
    "router.post('/login', async (req, res) => { await prisma.log.create({}); });",
    "router.post('/webhooks/stripe', async (req, res) => { await prisma.sale.create({}); });",
    "router.get('/posts', async (req, res) => { res.json(await prisma.post.findMany()); });",
    "router.post('/total', (req, res) => { const seen = new Set(); seen.add(1); res.json(1); });",
    "router.post('/notes', handlers.fromSomewhereElse);",
    "// router.post('/notes', async (req, res) => { await prisma.note.create({}); });",
    "router.delete('/notes/:id', requireAuth, requireAdmin, async (req, res) => { await prisma.note.delete({}); });",
    "router.get('/posts/:id', requireAuth, async (req, res) => { res.json(await prisma.post.findUnique({})); });",
    "router.delete('/notes/:id', requireAuth, async (req, res) => { const n = await Note.findById(req.params.id);\n"
    " if (n.user.toString() !== req.user.id) return res.sendStatus(403); await n.remove(); });",
])
def test_express_routes_that_are_fine(tmp_path, route):
    assert scan(tmp_path, {"notes.js": LOGIN + SAFE + route}) == []


def test_express_handler_in_another_file(tmp_path):
    files = {
        "src/server.js": "const orders = require('./routes/orderRoutes');\napp.use('/api/orders', orders);\n",
        "src/routes/orderRoutes.js":
            "const { getOrder, pay } = require('../controllers/orders.js');\nconst { protect, admin } = require('../auth');\n"
            "router.route('/').get(protect, admin, all);\nrouter.route('/:id').get(protect, getOrder);\n"
            "router.route('/:id/pay').put(protect, pay);\n",
        "src/auth.js": "exports.protect = () => {};",
        "src/controllers/orders.js":
            "const getOrder = asyncHandler(async (req, res) => { res.json(await Order.findById(req.params.id)); });\n"
            "const pay = asyncHandler(async (req, res) => {\n  const o = await Order.findById(req.params.id);\n"
            "  o.isPaid = true; await o.save();\n});\nmodule.exports = { getOrder, pay };\n",
    }
    assert scan(tmp_path, files) == [("no-owner", "src/routes/orderRoutes.js", 4)]
    files["src/server.js"] = files["src/server.js"].replace("orders);", "requireAdmin, orders);")
    assert scan(tmp_path, files) == []


def test_express_class_handlers(tmp_path):
    assert scan(tmp_path, {
        "routes/index.js": "const Allocations = require('./allocations');\nconst h = new Allocations(db);\n"
                           "app.get('/allocations/:userId', isLoggedIn, h.show);\n",
        "routes/allocations.js": "function Allocations(db) {\n  this.show = (req, res) => {\n"
                                 "    const { userId } = req.params;\n    allocationsDAO.getByUserId(userId, done);\n  };\n}\n",
    }) == [("no-owner", "routes/index.js", 3)]


def test_no_login_anywhere_is_one_finding(tmp_path):
    routes = "".join(f"app.post('/{n}', async (req, res) => {{ await prisma.{n}.create({{}}); }});\n" for n in "abc")
    assert scan(tmp_path, {"app.js": routes}) == [("no-login-anywhere", "app.js", 1)]
    assert scan(tmp_path, {"app.js": routes.split("\n")[0]}) == []


# ---- Next.js -------------------------------------------------------------- #
NEXT_OK = ("export async function DELETE(req, { params }) {\n  const session = await auth();\n"
           "  if (!session?.user) return new Response(null, { status: 401 });\n"
           "  await prisma.note.delete({ where: { id: params.id, ownerId: session.user.id } });\n}\n")


def test_next_route_handlers(tmp_path):
    no_owner = NEXT_OK.replace(", ownerId: session.user.id", "")
    no_login = "export async function POST(req) {\n  await prisma.tag.create({ data: await req.json() });\n}\n"
    assert scan(tmp_path, {"app/api/notes/[id]/route.ts": NEXT_OK, "app/api/docs/[id]/route.ts": no_owner,
                           "app/(x)/api/tags/route.ts": no_login}) == [
        ("no-login", "app/(x)/api/tags/route.ts", 1), ("no-owner", "app/api/docs/[id]/route.ts", 1)]


def test_next_identity_held_in_a_variable(tmp_path):
    ok = NEXT_OK.replace("ownerId: session.user.id", "by: me").replace("  if", "  const me = session.user.id;\n  if")
    clerk = ("export async function DELETE(req, { params }) {\n  const { userId } = await auth();\n"
             "  if (!userId) return new Response(null, { status: 401 });\n"
             "  await db.delete(notes).where(eq(notes.id, params.id));\n}\n")
    assert scan(tmp_path, {"app/api/notes/[id]/route.ts": ok, "app/api/docs/[id]/route.ts": clerk}) == [
        ("no-owner", "app/api/docs/[id]/route.ts", 1)]


def test_next_server_action_and_middleware(tmp_path):
    action = "'use server';\n\nexport async function removeTag(id) {\n  await prisma.tag.delete({ where: { id } });\n}\n"
    files = {"app/api/notes/[id]/route.ts": NEXT_OK, "app/actions.ts": action}
    assert scan(tmp_path, files) == [("no-login", "app/actions.ts", 3)]
    guard = "import { withAuth } from 'next-auth/middleware';\nexport default withAuth({});\n"
    assert scan(tmp_path, {**files, "middleware.ts": guard}) == []


def test_row_security_in_the_database_is_left_alone(tmp_path):
    route = ("export async function DELETE(req, { params }) {\n  const supabase = createClient();\n"
             "  await supabase.from('notes').delete().eq('id', params.id);\n}\n")
    assert scan(tmp_path, {"app/api/notes/[id]/route.ts": NEXT_OK, "app/api/docs/[id]/route.ts": route}) == []


# ---- Python --------------------------------------------------------------- #
FASTAPI = '''from fastapi import APIRouter, Depends
router = APIRouter()

@router.get("/items/{id}")
def read(id: int, session: SessionDep, current_user: CurrentUser):
    item = session.get(Item, id)
    if item.owner_id != current_user.id:
        raise HTTPException(403)

@router.delete("/orders/{id}")
def remove(id: int, session: SessionDep, current_user: CurrentUser):
    session.delete(session.get(Order, id))

@router.post("/tags")
def add(tag: Tag, session: Session = Depends(get_session)):
    session.add(tag)
'''


def test_fastapi(tmp_path):
    assert scan(tmp_path, {"api/items.py": FASTAPI}) == [("no-login", "api/items.py", 15), ("no-owner", "api/items.py", 11)]


@pytest.mark.parametrize("old, new", [
    ("router = APIRouter()", "router = APIRouter(dependencies=[Depends(require_admin)])"),
    ('@router.post("/tags")', '@router.post("/tags", dependencies=[Depends(get_current_user)])'),
])
def test_fastapi_guard_on_the_router_or_route(tmp_path, old, new):
    assert "no-login" not in [k for k, *_ in scan(tmp_path, {"api/items.py": FASTAPI.replace(old, new)})]


def test_flask(tmp_path):
    app = ("from flask import Flask, session\n\n@app.route('/a/<int:id>', methods=['POST'])\n@login_required\n"
           "def a(id):\n    n = Note.query.get(id)\n    if n.user_id != current_user.id: abort(403)\n    db.session.commit()\n\n"
           "@app.route('/b', methods=['POST'])\ndef b():\n    db.session.add(Note())\n")
    assert scan(tmp_path, {"app.py": app}) == [("no-login", "app.py", 11)]
    before = "\n@app.before_request\ndef check():\n    if 'user' not in session: return redirect(url_for('login'))\n"
    assert scan(tmp_path, {"app.py": app + before}) == []
    assert scan(tmp_path, {"app.py": "from flask import x\ndef ("}) == []


def test_python_owner_passed_as_an_argument(tmp_path):
    app = ("from flask import Flask\n\n@app.route('/orders/<int:id>', methods=['DELETE'])\n@login_required\ndef remove(id):\n"
           "    db.session.delete(Order.query.filter_by(id=id, user=current_user).first())\n")
    assert scan(tmp_path, {"app.py": app}) == []
    assert scan(tmp_path, {"app.py": app.replace(", user=current_user", "")}) == [("no-owner", "app.py", 5)]


def test_tests_and_vendored_code_are_skipped(tmp_path):
    bad = LOGIN + SAFE + "router.post('/x', async (req, res) => { await prisma.x.create({}); });"
    assert scan(tmp_path, {"tests/a.js": bad, "node_modules/a/b.js": bad, "a.test.js": bad}) == []


@pytest.mark.parametrize("setup", [
    "app.use(session({ secret: process.env.SESSION_SECRET }));\n",
    "app.use((req, res, next) => { res.locals.user = req.user; next(); });\n",
])
def test_session_setup_is_not_a_guard(tmp_path, setup):
    bad = "router.post('/notes', async (req, res) => { await prisma.note.create({ data: req.body }); });\n"
    assert scan(tmp_path, {"notes.js": LOGIN + SAFE + setup + bad}) == [("no-login", "notes.js", 5)]


def test_guard_reaches_nested_routers(tmp_path):
    files = {
        "app.js": "const api = require('./routes');\napp.use('/api', requireAuth, api);\n",
        "routes/index.js": "const tags = require('./tags');\nrouter.use('/tags', tags);\n",
        "routes/tags.js": "router.post('/', async (req, res) => { await Tag.create(req.body); });\n",
        "notes.js": LOGIN + SAFE,
    }
    assert scan(tmp_path, files) == []
    assert scan(tmp_path, {"app.js": files["app.js"].replace("requireAuth, ", "")}) == [("no-login", "routes/tags.js", 1)]


def test_owner_compared_with_a_method(tmp_path):
    route = ("import authentication from './authentication';\nrouter.use(authentication);\n"
             "router.delete('/blogs/:id', asyncHandler(async (req, res) => {\n  const blog = await Blog.findById(req.params.id);\n"
             "  if (!blog.author.equals(req.user._id)) throw new ForbiddenError();\n  await blog.remove();\n}));\n")
    guard = "router.use(asyncHandler(async (req, res, next) => { if (!req.user) throw new Error(); next(); }));\n"
    assert scan(tmp_path, {"blogs.js": route, "authentication.js": guard}) == []
    assert scan(tmp_path, {"blogs.js": route.replace("!blog.author.equals(req.user._id)", "!req.user")}) == [
        ("no-owner", "blogs.js", 3)]
