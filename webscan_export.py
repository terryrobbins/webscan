"""Sortable exports for WebScan: a self-contained HTML report (with screenshots) and an Excel .xlsx."""
import base64
import csv
import html
import io
import re
import zipfile
from xml.sax.saxutils import escape as xesc

from webscan_config import CHECK_GROUPS, GROUP_IDS
from webscan_results import checked_groups, scheme_of
from webscan_shots import find_shot

HEAD = {"ip": "IP", "name": "Name", "category": "Category", "redirect": "Redirects to", "port": "Port", "url": "URL", "status": "Status", "title": "Title", "server": "Server",
        "ot_ports": "OT ports", "ot_count": "OT count", "common_ports": "Common ports",
        "greetings": "Service greetings"}
HEAD.update({f"{g['id']}_ports": g["label"] for g in CHECK_GROUPS if g["id"] not in ("ot", "common")})
XML_BAD = re.compile("[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def report_table(rows, columns):
    """(columns, rows) for a report: leave out port groups no row checked, and write
    "not checked" where only some rows checked a group."""
    used = {g for r in rows for g in checked_groups(r)}
    group_of = {f"{g}_ports": g for g in GROUP_IDS}
    group_of["ot_count"] = "ot"
    greeted = any(r.get("greetings") for r in rows)
    cols = [c for c in columns if c != "checked" and (greeted or c != "greetings")
            and (c not in group_of or group_of[c] in used)]
    if "name" in cols:                   # shown beside the address, and only if any row has one
        cols.remove("name")
        if any(r.get("name") for r in rows):
            cols.insert(cols.index("ip") + 1, "name")
    if "category" in cols:
        cols.remove("category")
        if any(r.get("category") for r in rows):
            cols.insert(cols.index("title") + 1 if "title" in cols else len(cols), "category")
    if "redirect" in cols:               # next to the status, and only if any row was redirected
        cols.remove("redirect")
        if any(r.get("redirect") for r in rows):
            cols.insert(cols.index("url") + 1 if "url" in cols else len(cols), "redirect")
    out = [{**r, **{c: "not checked" for c in cols
                    if c in group_of and group_of[c] not in checked_groups(r)}} for r in rows]
    return cols, out
NUMERIC = ("port", "status", "ot_count")

REPORT_CSS = """body{font:14px system-ui,sans-serif;margin:20px}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#223;color:#fff;cursor:pointer;position:sticky;top:0}tr:nth-child(even){background:#f5f5f8}
img{width:240px;border:1px solid #999;cursor:zoom-in}img.big{width:900px;cursor:zoom-out}input{padding:6px;width:300px;margin-bottom:10px}"""

REPORT_JS = """
const t=document.getElementById('t'),tb=t.tBodies[0];let dir=1,last=-1;
const val=td=>{const v=(td.dataset.v??td.textContent).trim();
  if(/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(v))return v.split('.').reduce((a,b)=>a*256+(+b),0);
  return v!==''&&!isNaN(v)?+v:v.toLowerCase()};
t.tHead.querySelectorAll('th').forEach((th,i)=>th.onclick=()=>{dir=last===i?-dir:1;last=i;
  [...tb.rows].sort((a,b)=>{const x=val(a.cells[i]),y=val(b.cells[i]);return(x>y?1:x<y?-1:0)*dir}).forEach(r=>tb.appendChild(r))});
document.getElementById('q').oninput=e=>{const q=e.target.value.toLowerCase();
  [...tb.rows].forEach(r=>r.style.display=r.textContent.toLowerCase().includes(q)?'':'none')};
"""


def build_html_report(name, rows, columns, shot_dir):
    """A standalone HTML report of the results with screenshots built in, sortable and filterable."""
    esc = html.escape
    columns, rows = report_table(rows, columns)
    trs = []
    for r in rows:
        f = find_shot(shot_dir, r.get("ip", ""), r.get("port", ""), scheme_of(r), r.get("name", ""))
        has = bool(f)
        img = ""
        if has:
            b64 = base64.b64encode(f.read_bytes()).decode()
            img = f'<img src="data:image/png;base64,{b64}" onclick="this.classList.toggle(\'big\')">'
        cells = "".join(f"<td>{esc(str(r.get(c, '')))}</td>" for c in columns)
        trs.append(f'<tr>{cells}<td data-v="{1 if has else 0}">{img}</td></tr>')
    ths = "".join(f"<th>{HEAD[c]}</th>" for c in columns) + "<th>Screenshot</th>"
    return (f'<!doctype html><meta charset="utf-8"><title>WebScan report - {esc(name)}</title><style>{REPORT_CSS}</style>'
            f'<h2>WebScan report - {esc(name)}</h2><p>{len({r.get("ip") for r in rows})} host(s), {len(rows)} result(s). Click a column header to sort; '
            f'click a screenshot to enlarge.</p><input id="q" placeholder="Filter...">'
            f'<table id="t"><thead><tr>{ths}</tr></thead><tbody>{"".join(trs)}</tbody></table><script>{REPORT_JS}</script>')


def _col(i):
    """0 -> A, 25 -> Z, 26 -> AA"""
    name = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        name = chr(65 + r) + name
    return name


# cell styles: 0 plain, 1 heading, 2 body, 3 body in the banded colour, 4 highlighted
XLSX_STYLES = (
    '<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="3"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><color rgb="FF9C0006"/><name val="Calibri"/></font></fonts>'
    '<fills count="5"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
    + "".join(f'<fill><patternFill patternType="solid"><fgColor rgb="{c}"/><bgColor indexed="64"/></patternFill></fill>'
              for c in ("FF222233", "FFF2F2F7", "FFFFE3E3"))
    + '</fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border>'
    + "".join(f'<{side} style="thin"><color rgb="FFBFBFC8"/></{side}>' for side in ("left", "right", "top", "bottom"))
    + '<diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="5"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    + "".join(f'<xf numFmtId="0" fontId="{font}" fillId="{fill}" borderId="1" xfId="0" applyFont="1" applyFill="1" '
              'applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
              for font, fill in ((1, 2), (0, 0), (0, 3), (2, 4)))
    + '</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')


def _workbook(sheets):
    """Minimal .xlsx. sheets is [(name, headings, rows of values, numeric column numbers, widths)],
    optionally followed by a function (row number, column number) -> True to highlight a cell.
    Each sheet is laid out as a table with borders and banded rows, and gets a frozen heading row with sort/filter arrows. Text stays text: nothing is
    written as a formula."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/package/2006/relationships"
    od = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

    def cell(ref, v, numeric, style):
        """One spreadsheet cell: a number if it is one, otherwise text."""
        sv = XML_BAD.sub("", str("" if v is None else v))[:32767]   # control characters or a longer
        if numeric and re.fullmatch(r"\d+(\.\d+)?", sv):               # cell would make it unreadable
            return f'<c r="{ref}" s="{style}"><v>{sv}</v></c>'
        return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t>{xesc(sv)}</t></is></c>'

    def sheet_xml(headings, rows, numeric, widths, highlight=None):
        """One worksheet: heading row, banded rows, column widths and a filter."""
        body = ['<row r="1">' + "".join(cell(f"{_col(i)}1", h, False, 1) for i, h in enumerate(headings)) + "</row>"]
        for n, r in enumerate(rows, 2):
            band = 3 if n % 2 else 2
            body.append(f'<row r="{n}">' + "".join(
                cell(f"{_col(i)}{n}", v, i in numeric, 4 if highlight and highlight(n - 2, i) else band)
                for i, v in enumerate(r)) + "</row>")
        cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths))
        return (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="{ns}">'
                '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
                f'<cols>{cols}</cols><sheetData>{"".join(body)}</sheetData>'
                f'<autoFilter ref="A1:{_col(len(headings) - 1)}{len(rows) + 1}"/></worksheet>')

    numbers = range(1, len(sheets) + 1)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   + '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for n in numbers)
                   + '</Types>')
        z.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{rel}">'
                                  f'<Relationship Id="rId1" Type="{od}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}" xmlns:r="{od}"><sheets>'
                   + "".join(f'<sheet name="{xesc(s[0])}" sheetId="{n}" r:id="rId{n}"/>' for n, s in zip(numbers, sheets))
                   + "</sheets></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{rel}">'
                   + "".join(f'<Relationship Id="rId{n}" Type="{od}/worksheet" Target="worksheets/sheet{n}.xml"/>' for n in numbers)
                   + f'<Relationship Id="rId{len(sheets) + 1}" Type="{od}/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", XLSX_STYLES)
        for n, s in zip(numbers, sheets):
            z.writestr(f"xl/worksheets/sheet{n}.xml", sheet_xml(*s[1:]))
    return buf.getvalue()


def build_xlsx(rows, columns):
    """Scan results as .xlsx."""
    columns, rows = report_table(rows, columns)
    widths = [16, 16, 32] + [24] * max(0, len(columns) - 3)
    return _workbook([("WebScan", [HEAD[c] for c in columns], [[r.get(c, "") for c in columns] for r in rows],
                      {i for i, c in enumerate(columns) if c in NUMERIC}, widths[:len(columns)])])


# findings
# The same table as the Findings tab (same columns, same order), then detail columns.
FINDING_COLUMNS = [      # heading, width in Excel
    ("#", 6), ("What it could give", 30), ("ATT&CK tactic", 30), ("Technique", 24), ("Finding", 28),
    ("Software", 28), ("Where", 36), ("CVSS", 7), ("EPSS %", 8), ("Flags", 26),
    ("Mitigations", 44), ("Why this mapping", 60), ("Confidence", 14), ("Description", 90), ("Evidence", 44)]
SHOWN_COLUMNS = 10       # how many of them the web table shows
NUMBER_COLUMNS = {"#", "CVSS", "EPSS %"}
CAVEATS = ("Possible findings, not verified. A match is not proof of a vulnerability, and no match does not mean a "
           "system is safe. For CVEs, \"what it could give\" and the technique are WebScan's estimate from the CVSS "
           "score, not an official MITRE or NVD mapping. Read each description.")
NOTICES = ("This product uses data from the NVD API but is not endorsed or certified by the NVD. Known exploited list: "
           "CISA KEV. EPSS: FIRST.org. © The MITRE Corporation. This work is reproduced and distributed with the "
           "permission of The MITRE Corporation.")


def flags_of(item):
    """The warning words for a finding: known exploited, needs conditions, borderline version."""
    return [text for text, on in (("known exploited", item["kev"]), ("needs conditions", item["conditional"]),
                                  ("borderline version", item["borderline"])) if on]


def finding_cells(result, item, limit=None):
    """One finding as a list of values in FINDING_COLUMNS order. limit caps the addresses listed."""
    tactics = {t["key"]: t for t in result["tactics"]}
    places = result["locations"][item["group"]]
    where = ", ".join(places[:limit])
    if limit and len(places) > limit:
        where += f", and {len(places) - limit} more (the CSV lists all)"
    return [item["order"], result["access"][item["access"]],
            "; ".join(f"{tactics[k]['name']} ({tactics[k]['id']})" for k in item["tactics"]),
            "; ".join(f"{t} {result['techniques'][t]['name']}" for t in item["techniques"]),
            item["name"], item["software"], where, "" if item["cvss"] is None else item["cvss"],
            "" if item["epss"] is None else round(item["epss"] * 100, 1), ", ".join(flags_of(item)),
            "; ".join(f"{m} {result['mitigations'][m]['name']}" for m in item["mitigations"]),
            item["why"], item["confidence"], item["about"] if item["type"] == "cve" else "", "; ".join(item["evidence"])]


def select_findings(result, ids=None):
    """The findings named by ids, in that order (what is on screen); all of them if ids is None."""
    if ids is None:
        return list(result["items"])
    known = {i["id"]: i for i in result["items"]}
    return [known[i] for i in dict.fromkeys(ids) if i in known]


def _safe_cell(v):
    """Make a value safe for a spreadsheet, so a banner cannot become a formula."""
    s = str(v)
    return "'" + s if s[:1] in "=+-@\t\r" else s      # banners are untrusted: no spreadsheet formulas


def findings_csv(result, items):
    """The findings as CSV."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow([h for h, _ in FINDING_COLUMNS])
    for item in items:
        w.writerow([_safe_cell(v) for v in finding_cells(result, item)])
    return buf.getvalue()


def _about(result, name, items, note):
    """The About rows for an export: scan, filters, database versions and caveats."""
    meta = result["db"] or {}
    return [("Scan", name), ("Findings in this export", f"{len(items)} of {len(result['items'])}"),
            ("Filters and sort", note or "none"),
            ("Database", f"built {meta.get('built', '?')}; ATT&CK {meta.get('attack_version', '?')}; "
                         f"KEV {meta.get('kev_version', '?')}; EPSS {meta.get('epss_date', '?')}"),
            ("Read this", CAVEATS),
            ("Banners not checked for CVEs", result["unrecognised_count"]), ("Notices", NOTICES)]


def findings_xlsx(result, items, name, note=""):
    """The findings as an Excel workbook, with an About sheet."""
    headings = [h for h, _ in FINDING_COLUMNS]
    return _workbook([
        ("Findings", headings, [finding_cells(result, i, limit=200) for i in items],
         {n for n, h in enumerate(headings) if h in NUMBER_COLUMNS}, [w for _, w in FINDING_COLUMNS],
         lambda row, col: col == 1 and items[row]["access"] == "initial"),
        ("About", ["Item", "Value"], _about(result, name, items, note), set(), [32, 120])])


FINDING_CSS = """td:nth-child(14){min-width:420px}td:nth-child(12){min-width:260px}td:nth-child(11){min-width:220px}
td:nth-child(5),td:nth-child(7){min-width:130px}.wrap{overflow-x:auto}
.initial{background:#ffe3e3;font-weight:600}.sum{width:auto;margin-bottom:14px}.sum th{cursor:default;position:static}"""


def findings_html(result, items, name, note=""):
    """The findings as a standalone HTML page, with a count per ATT&CK tactic."""
    esc = lambda v: html.escape(str(v))
    heads = "".join(f"<th>{esc(h)}</th>" for h, _ in FINDING_COLUMNS)
    trs = []
    for item in items:
        cells = finding_cells(result, item, limit=50)
        trs.append("<tr>" + "".join(
            f'<td class="initial">{esc(v)}</td>' if n == 1 and item["access"] == "initial" else f"<td>{esc(v)}</td>"
            for n, v in enumerate(cells)) + "</tr>")
    counts = []
    for t in result["tactics"]:
        n = sum(t["key"] in i["tactics"] for i in items)
        if n:
            counts.append(f"<tr><td>{esc(t['name'])}</td><td>{esc(t['id'])}</td><td>{n}</td></tr>")
    unmapped = sum(not i["tactics"] for i in items)
    if unmapped:
        counts.append(f"<tr><td>Not mapped: needs review</td><td></td><td>{unmapped}</td></tr>")
    about = "".join(f"<p><b>{esc(k)}:</b> {esc(v)}</p>" for k, v in _about(result, name, items, note))
    return (f'<!doctype html><meta charset="utf-8"><title>WebScan findings - {esc(name)}</title>'
            f'<style>{REPORT_CSS}{FINDING_CSS}</style><h2>WebScan findings - {esc(name)}</h2><p><b>{esc(CAVEATS)}</b></p>'
            '<table class="sum"><thead><tr><th>ATT&amp;CK tactic</th><th>ID</th><th>Findings</th></tr></thead>'
            f'<tbody>{"".join(counts)}</tbody></table>'
            '<p>One finding can count under more than one tactic. Click a column header to sort.</p>'
            f'<input id="q" placeholder="Filter..."><div class="wrap"><table id="t"><thead><tr>{heads}</tr></thead>'
            f'<tbody>{"".join(trs)}</tbody></table></div>{about}<script>{REPORT_JS}</script>')
