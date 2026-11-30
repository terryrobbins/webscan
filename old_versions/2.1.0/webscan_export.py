"""Sortable exports for WebScan: a self-contained HTML report (with screenshots) and an Excel .xlsx."""
import base64
import html
import io
import re
import zipfile
from xml.sax.saxutils import escape as xesc

from webscan_config import CHECK_GROUPS, GROUP_IDS, VERSION
from webscan_results import checked_groups, scheme_of
from webscan_shots import find_shot

HEAD = {"ip": "IP", "port": "Port", "url": "URL", "status": "Status", "title": "Title", "server": "Server",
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
    esc = html.escape
    columns, rows = report_table(rows, columns)
    trs = []
    for r in rows:
        f = find_shot(shot_dir, r.get("ip", ""), r.get("port", ""), scheme_of(r))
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
            f'click a screenshot to enlarge. WebScan {VERSION}.</p><input id="q" placeholder="Filter...">'
            f'<table id="t"><thead><tr>{ths}</tr></thead><tbody>{"".join(trs)}</tbody></table><script>{REPORT_JS}</script>')


def _col(i):
    return chr(65 + i)


def build_xlsx(rows, columns):
    """Minimal .xlsx: frozen header row with sort/filter arrows on every column."""
    columns, rows = report_table(rows, columns)

    def cell(i, n, v):
        ref = f"{_col(i)}{n}"
        sv = XML_BAD.sub("", str(v))     # control characters would make the workbook unreadable
        if columns[i] in NUMERIC and sv.isdigit():
            return f'<c r="{ref}"><v>{int(sv)}</v></c>'
        return f'<c r="{ref}" t="inlineStr"><is><t>{xesc(sv)}</t></is></c>'

    body = ['<row r="1">' + "".join(
        f'<c r="{_col(i)}1" t="inlineStr"><is><t>{HEAD[c]}</t></is></c>' for i, c in enumerate(columns)) + "</row>"]
    for n, r in enumerate(rows, 2):
        body.append(f'<row r="{n}">' + "".join(cell(i, n, r.get(c, "")) for i, c in enumerate(columns)) + "</row>")
    last = f"{_col(len(columns) - 1)}{len(rows) + 1}"
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    sheet = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="{ns}">'
             '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
             '<cols><col min="1" max="2" width="16" customWidth="1"/><col min="3" max="3" width="32" customWidth="1"/>'
             f'<col min="4" max="{max(4, len(columns))}" width="24" customWidth="1"/></cols>'
             f'<sheetData>{"".join(body)}</sheetData><autoFilter ref="A1:{last}"/></worksheet>')
    rel = "http://schemas.openxmlformats.org/package/2006/relationships"
    od = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{rel}">'
                                  f'<Relationship Id="rId1" Type="{od}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{ns}" xmlns:r="{od}">'
                                      '<sheets><sheet name="WebScan" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="{rel}">'
                                                 f'<Relationship Id="rId1" Type="{od}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()
