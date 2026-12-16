"""Programmatic verification of the Dashboard page after refresh.

Renders the real MainWindow offscreen against the smoke case, selects the
case, refreshes the dashboard, then asserts the tables match the database
row-for-row (counts, columns, cell text) and reports row heights.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "smoke" / "tm_smoke_data"

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from PySide6.QtWidgets import QApplication  # noqa: E402
from clueslate.config import AppConfig  # noqa: E402
from clueslate.core.database import Database  # noqa: E402
from clueslate.acquisition.evidence import EvidenceStore  # noqa: E402
from clueslate.ui.app_context import AppContext  # noqa: E402
from clueslate.ui.main_window import MainWindow  # noqa: E402

app = QApplication.instance() or QApplication(sys.argv)

cfg = AppConfig(data_dir=DATA)
db = Database(cfg.db_path)
cid = db.query("SELECT MAX(id) AS id FROM cases")[0]["id"]
print(f"case_id={cid}")

ctx = AppContext(db, EvidenceStore(db, cfg.evidence_dir), cfg)
win = MainWindow(ctx)
win.resize(1600, 1000)
win.show()
app.processEvents()

ctx.set_case(cid)
app.processEvents()

dash = win._pages_by_key["dashboard"]
win._show("dashboard")   # _show() also calls page.refresh()
app.processEvents()

rt = dash.runs_table
st = dash.sev_table
tt = dash.top_table

# --- expected data from DB -------------------------------------------------
runs = db.list_runs(cid)[:10]
findings = db.list_findings(cid)
sev_counts: dict[str, int] = {}
for f in findings:
    sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
order = ["critical", "high", "medium", "low", "informational"]
exp_sev = [(s, sev_counts[s]) for s in order if sev_counts.get(s)]
sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
exp_top = sorted(findings, key=lambda f: (-sev_order.get(f["severity"], 0), f["id"]))[:12]

checks = []


def check(name, got, exp):
    ok = got == exp
    checks.append((name, ok, got, exp))
    print(f"{'PASS' if ok else 'FAIL'}  {name}: got={got!r} exp={exp!r}")


check("runs_table.rowCount", rt.rowCount(), len(runs))
check("runs_table.columnCount", rt.columnCount(), 5)
check("sev_table.rowCount", st.rowCount(), len(exp_sev))
check("sev_table.columnCount", st.columnCount(), 3)
check("top_table.rowCount", tt.rowCount(), len(exp_top))
check("top_table.columnCount", tt.columnCount(), 4)

# cell contents of runs_table vs DB
mismatch = []
for i, r in enumerate(runs):
    st_json = json.loads(r["stats"] or "{}")
    exp_cells = [
        str(r["id"]),
        (r["started_at"] or "")[:19].replace("T", " "),
        r["status"],
        str(st_json.get("findings_new", "—")),
        str(st_json.get("errors", "—")),
    ]
    got_cells = []
    for c in range(5):
        it = rt.item(i, c)
        got_cells.append(it.text() if it else None)
    if got_cells != exp_cells:
        mismatch.append((i, got_cells, exp_cells))
check("runs_table.cell_contents", mismatch, [])

# severity table cells
sev_mismatch = []
for i, (sev, n) in enumerate(exp_sev):
    c1 = st.item(i, 1)
    c2 = st.item(i, 2)
    exp = [str(n), f"{100*n/max(len(findings),1):.0f}%"]
    got = [c1.text() if c1 else None, c2.text() if c2 else None]
    if got != exp:
        sev_mismatch.append((i, got, exp))
check("sev_table.cell_contents", sev_mismatch, [])

# top findings: first column = F<id> in descending id order of severity sort
exp_ids = [f"F{f['id']}" for f in exp_top]
got_ids = [tt.item(i, 0).text() if tt.item(i, 0) else None for i in range(tt.rowCount())]
check("top_table.id_column", got_ids, exp_ids)

# row heights
for name, tbl in (("runs_table", rt), ("sev_table", st), ("top_table", tt)):
    heights = [tbl.rowHeight(i) for i in range(tbl.rowCount())]
    print(f"INFO  {name} row heights: {heights} (all>0: {all(h > 0 for h in heights)})")
    check(f"{name}.rowHeight>0", all(h > 0 for h in heights), True)

# visibility sanity
check("runs_table.isVisible", rt.isVisible(), True)
check("top_table.isVisible", tt.isVisible(), True)

failed = [c for c in checks if not c[1]]
print(f"\nRESULT: {len(checks) - len(failed)}/{len(checks)} checks passed")
if failed:
    print("FAILED CHECKS:")
    for name, _, got, exp in failed:
        print(f"  {name}: got={got!r} exp={exp!r}")
    sys.exit(1)
print("DASHBOARD_VERIFIED")