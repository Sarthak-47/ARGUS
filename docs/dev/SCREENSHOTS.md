# Capturing real GUI screenshots for marketing/README

The GUI ships with **no bundled demo data** by design (every screen shows real
engine output or an honest empty state). To get a populated, real screenshot for
the README/launch posts, generate a real report and drop it where the browser dev
build looks for one.

## Steps (verified working)

1. Generate a real combined scan + attack report from the bundled demo target:

   ```bash
   python -c "
   import json, tempfile, shutil
   from pathlib import Path
   from argus.demo.target import SAMPLE_FILES, DemoServer
   from argus.pipeline import _do_scan
   from argus.llm.orchestrator import run_attack_sync

   tmp = Path(tempfile.mkdtemp(prefix='argus-shot-'))
   for name, content in SAMPLE_FILES.items():
       (tmp / name).write_text(content, encoding='utf-8')

   result = _do_scan(str(tmp), deep=False, depth=None, no_llm=True)

   server = DemoServer().start()
   try:
       findings, reports, _eps = run_attack_sync(server.url)
       for f in findings:
           result.add(f)
   finally:
       server.stop()

   shutil.rmtree(tmp, ignore_errors=True)
   Path('gui/public/report.json').write_text(json.dumps(result.to_dict(), indent=2), encoding='utf-8')
   print('findings:', len(result.findings), 'risk:', result.risk_score, result.risk_band)
   "
   ```

   This produces a real, non-fabricated report (last verified: 26 findings, risk
   100/CRITICAL) — `gui/public/report.json` is gitignored, so this never ships.

2. Start the GUI dev server: `cd gui && npm run dev` (or via the Claude Code preview
   tool using the `argus-gui` launch config).

3. Open `http://localhost:5173`. Overview, Findings and Code show the dropped-in
   report straight away. Nothing scrolls, so a 1440 by 900 window holds each
   screen whole.

4. Live attack needs the native app and a running target: start a scan of a local
   folder with an address to attack, and capture it once an agent has got in.

## Where to use the results

- README: the `docs/assets/app-*.jpg` images in the "Desktop GUI" section, one
  light and one dark of each.
- Launch posts (`docs/launch/` drafts, if kept, or wherever they were saved):
  attach alongside `website/assets/og-image.jpg`.
- Keep them under `docs/assets/` as JPGs, small enough not to bloat the repo.
  Check that no path in the picture shows your user name.
