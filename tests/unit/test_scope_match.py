"""Checking one organisation and then opening another one's record."""

from __future__ import annotations

import pytest

from argus.scanner.api_routes import scan_api_routes

TRPC = """import { initTRPC, TRPCError } from '@trpc/server';
const t = initTRPC.context<Context>().create();
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next();
});
"""


def found(tmp_path, files: dict[str, str]) -> list[str]:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return [r for f in scan_api_routes(tmp_path) if f.detector == "api-routes:other-scope" for r in f.metadata["routes"]]


def procedure(body: str, kind: str = "mutation", more: str = "") -> dict[str, str]:
    return {"src/trpc.ts": TRPC, "src/routers/invoice.ts": f"""import {{ protectedProcedure }} from '../trpc';
{more}
export const invoiceRouter = router({{
  run: protectedProcedure.input(z.object({{ id: z.string(), organizationId: z.string() }})).{kind}(async ({{ ctx, input }}) => {{
    {body}
  }}),
}});
"""}


CHECK = "await requirePermission(ctx.session.user.id, input.organizationId, 'invoice.write');\n"
DELETE = "return ctx.db.invoice.delete({ where: { id: input.id } });"


@pytest.mark.parametrize("body", [
    CHECK + DELETE,
    "const { id, organizationId } = input;\nawait assertMember(ctx.session.user.id, organizationId);\nawait db.invoice.update({ where: { id }, data: { paid: true } });",
    # a membership looked up by hand
    "const m = await db.member.findFirst({ where: { userId: ctx.session.user.id, organizationId: input.organizationId } });\nif (!m) throw new Error('no');\n" + DELETE,
    CHECK + "await db.delete(invoices).where(eq(invoices.id, input.id));",
    # neither showing the organisation, nor logging it, nor writing it compares anything
    CHECK + "await db.invoice.findUnique({ where: { id: input.id }, include: { organization: true } });\n" + DELETE,
    CHECK + "await logActivity({ organizationId: input.organizationId, invoiceId: input.id });\n" + DELETE,
    CHECK + "return db.invoice.update({ where: { id: input.id }, data: { organizationId: input.organizationId } });",
    CHECK + "const invoice = await db.invoice.findUnique({ where: { id: input.id } });\nawait db.invoice.delete({ where: { id: invoice.id } });",
])
def test_record_picked_by_its_id_alone(tmp_path, body):
    assert found(tmp_path, procedure(body)) == ["MUTATION invoice.run"]


@pytest.mark.parametrize("body", [
    CHECK + "return db.invoice.delete({ where: { id: input.id, organizationId: input.organizationId } });",
    CHECK + "return db.invoice.delete({ where: { id: input.id, customer: { organizationId: input.organizationId } } });",
    CHECK + "const x = await db.invoice.findFirst({ where: { id: input.id, organizationId: input.organizationId } });\nif (!x) throw new Error('no');\n" + DELETE,
    CHECK + "const x = await db.invoice.findUnique({ where: { id: input.id } });\nif (x.organizationId !== input.organizationId) throw new Error('no');\n" + DELETE,
    CHECK + "const { organizationId } = await db.invoice.findUnique({ where: { id: input.id } });\nif (organizationId !== input.organizationId) throw new Error('no');\n" + DELETE,
    CHECK + "await assertInvoiceIn(input.id, input.organizationId);\n" + DELETE,
    CHECK + "await loadInvoice(ctx, input.id);\n" + DELETE,
    CHECK + "const all = await db.invoice.findMany({ where: { organizationId: input.organizationId } });\nif (!all.some((i) => i.id === input.id)) throw new Error('no');\n" + DELETE,
    # what the record hangs on is looked up inside the organisation
    CHECK + "const line = await db.line.findUnique({ where: { id: input.id } });\nconst x = await db.invoice.findFirst({ where: { id: line.invoiceId, organizationId: input.organizationId } });\nif (!x) throw new Error('no');\nawait db.line.delete({ where: { id: input.id } });",
    CHECK + "const own = forTenant(input.organizationId);\nawait own.invoice.delete({ where: { id: input.id } });",
    CHECK + "await db.organization.delete({ where: { id: input.id } });",
    CHECK + "await somethingElse(input.id);",
    # the organisation isn't checked at all: not this check's business
    "await db.note.create({ data: { organizationId: input.organizationId } });\n" + DELETE,
])
def test_record_tied_to_the_organisation(tmp_path, body):
    assert found(tmp_path, procedure(body)) == []


def test_reading_counts_only_when_that_is_what_the_route_does(tmp_path):
    read = CHECK + "return db.invoice.findUnique({ where: { id: input.id } });"
    assert found(tmp_path / "q", procedure(read, "query")) == ["QUERY invoice.run"]
    assert found(tmp_path / "m", procedure(read)) == []


SERVICE = """export const removeInvoice = async (workspaceId: string, invoiceId: string) => {
  const invoice = await InvoiceModel.findById(invoiceId);
  if (!invoice) throw new NotFound('Invoice not found in this workspace');
  await invoice.deleteOne();
};
"""


def express(service: str) -> dict[str, str]:
    return {
        "src/routes/invoice.ts": "import { remove } from '../controllers/invoice';\nconst router = Router();\nrouter.use(requireAuth);\n"
                                 "router.delete('/:id/workspace/:workspaceId', remove);\nexport default router;\n",
        "src/controllers/invoice.ts": """import { removeInvoice } from '../services/invoice';
import { getMemberRole } from '../services/member';
export const remove = asyncHandler(async (req, res) => {
  const id = idSchema.parse(req.params.id);
  const workspaceId = idSchema.parse(req.params.workspaceId);
  roleGuard(await getMemberRole(req.user._id, workspaceId), ['DELETE']);
  await removeInvoice(workspaceId, id);
  return res.json({ ok: true });
});
""", "src/services/invoice.ts": service}


def test_follows_the_controller_into_the_service(tmp_path):
    assert found(tmp_path / "a", express(SERVICE)) == ["DELETE /:id/workspace/:workspaceId"]
    tied = SERVICE.replace("  await invoice.del", "  if (invoice.workspace.toString() !== workspaceId) throw new NotFound('no');\n  await invoice.del")
    assert found(tmp_path / "b", express(tied)) == []
    # a service that can't be read may well compare them
    assert found(tmp_path / "c", express("export { removeInvoice } from 'elsewhere';\n")) == []


def test_next_route_and_server_action(tmp_path):
    route = """export async function DELETE(req: Request, { params }: Ctx) {
  const { teamId, memberId } = await params;
  const session = await getSession();
  await requireTeamRole(session.user.id, teamId, 'admin');
  await prisma.invite.delete({ where: { id: memberId } });
  return Response.json({ ok: true });
}
"""
    action = """'use server';
export async function removeInvite(teamId: string, inviteId: string) {
  await requireTeamRole(teamId, 'admin');
  await prisma.invite.delete({ where: { id: inviteId } });
}
"""
    assert found(tmp_path, {"app/api/teams/[teamId]/invites/[memberId]/route.ts": route, "app/actions.ts": action}) == [
        "ACTION removeInvite", "DELETE /api/teams/[teamId]/invites/[memberId]"]


def test_names_both_ids_in_plain_words(tmp_path):
    found(tmp_path, procedure(CHECK + DELETE))
    [f] = [f for f in scan_api_routes(tmp_path) if f.detector == "api-routes:other-scope"]
    assert f.cwe == "CWE-639" and "organizationId" in f.description and "id alone" in f.description


NEST = """import { Controller, Delete, Param, UseGuards } from '@nestjs/common';
@Controller('teams/:teamId/invoices')
@UseGuards(JwtAuthGuard, TeamMemberGuard)
export class InvoiceController {
  constructor(private readonly invoices: InvoiceService) {}

  @Delete(':id')
  remove(@Param('teamId') teamId: string, @Param('id') id: string) {
    return this.invoices.remove(teamId, id);
  }
}
"""


def test_nest_guard_and_service(tmp_path):
    service = """@Injectable()
export class InvoiceService {
  constructor(private readonly prisma: PrismaService) {}

  async remove(teamId: string, id: string) {
    return this.prisma.invoice.delete({ where: { id } });
  }
}
"""
    files = {"src/invoice.controller.ts": NEST, "src/invoice.service.ts": service}
    assert found(tmp_path / "a", files) == ["DELETE /teams/:teamId/invoices/:id"]
    files["src/invoice.service.ts"] = service.replace("where: { id }", "where: { id, teamId }")
    assert found(tmp_path / "b", files) == []
    # the service may call the ids something else
    files["src/invoice.service.ts"] = service.replace("teamId: string, id: string", "team: string, invoice: string").replace("where: { id }", "where: { id: invoice }")
    assert found(tmp_path / "c", files) == ["DELETE /teams/:teamId/invoices/:id"]
