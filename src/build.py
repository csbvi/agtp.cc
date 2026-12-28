#!/usr/bin/env python3
"""Assemble the AGTP specification page for agtp.cc.

index.html is a GENERATED artifact - edit the part files in this directory
and rebuild. The dated directories under 2026/ are frozen snapshots: to cut a
new draft, add a new dated path rather than rewriting an existing one.

Usage:
  python3 src/build.py                                    rebuild https://agtp.cc/
  python3 src/build.py --snapshot 2026/ED-agtp-3.0-20261228   also write that snapshot

Steps: concatenate parts, inline figures and the signed JSON examples, number sections and build the
table of contents, number examples and figures, add non-normative notices,
wrap BCP 14 keywords, validate anchors, and emit the page and v3/terms.html.

The JSON under v3/ is written by reference/make-vectors.mjs. Run that first when an
example or a schema changes."""
import os, re, sys, json, html

BUILD = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BUILD, ".."))
SITE = "https://agtp.cc/"

def _flag(name):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None

SNAPSHOT = _flag("--snapshot")

parts = sorted(p for p in os.listdir(BUILD) if re.match(r"part\d\d-.*\.html$", p))
body = "".join(open(os.path.join(BUILD, p), encoding="utf-8").read() for p in parts)
css = open(os.path.join(BUILD, "style.css"), encoding="utf-8").read()

# ---- 1. inline figures -------------------------------------------------------
body = re.sub(r"<!--FIG:([\w.-]+)-->",
              lambda m: open(os.path.join(BUILD, m.group(1)), encoding="utf-8").read(), body)

def example(m):
    """Inline a published file, so that the text and the test vectors cannot differ."""
    kind, path = m.groups()
    value = json.load(open(os.path.join(ROOT, path), encoding="utf-8"))
    if kind == "SUBJECT":
        value = value["credentialSubject"]
        caption = f'Only <code>credentialSubject</code> is shown. <a href="{SITE}{path}">Full signed file</a>'
    else:
        caption = f'<a href="{SITE}{path}">{path.split("/")[-1]}</a>'
    code = html.escape(json.dumps(value, indent=2, ensure_ascii=False), quote=False)
    return f'<pre><code>{code}</code></pre><p class="source">{caption}</p>'
body = re.sub(r"<!--(JSON|SUBJECT):([\w./-]+)-->", example, body)

# ---- 2. section numbering and TOC data ---------------------------------------
tok = re.compile(r"(<section\b[^>]*>|</section>|<h([2-4])>(.*?)</h\2>)", re.S)
stack, out, pos, toc = [], [], 0, []
top_num = top_app = 0
for m in tok.finditer(body):
    out.append(body[pos:m.start()]); pos = m.end()
    t = m.group(1)
    if t.startswith("<section"):
        sid = re.search(r'id="([^"]+)"', t); sid = sid.group(1) if sid else ""
        cls = re.search(r'class="([^"]*)"', t); cls = cls.group(1).split() if cls else []
        if not stack:
            if sid in ("abstract", "sotd"):
                frame = dict(kind="plain", label="")
            elif "appendix" in cls:
                top_app += 1
                frame = dict(kind="app", label=chr(ord("A") + top_app - 1))
            else:
                top_num += 1
                frame = dict(kind="num", label=str(top_num))
        else:
            parent = stack[-1]
            if parent["kind"] == "plain":
                frame = dict(kind="plain", label="")
            else:
                parent["children"] += 1
                frame = dict(kind=parent["kind"], label=f'{parent["label"]}.{parent["children"]}')
        frame.update(id=sid, cls=cls, children=0, awaiting=True)
        stack.append(frame); out.append(t); continue
    if t == "</section>":
        if not stack: sys.exit("unbalanced </section> near: " + body[m.start()-80:m.start()])
        stack.pop(); out.append(t); continue
    level, title = int(m.group(2)), m.group(3)
    frame = stack[-1] if stack else None
    if frame is None or frame["kind"] == "plain" or not frame["awaiting"]:
        out.append(t); continue
    frame["awaiting"] = False
    label, anchor = frame["label"], frame["id"]
    notice = '\n<p class="informative-notice">This section is non-normative.</p>' if "informative" in frame["cls"] else ""
    out.append(f'<h{level}><bdi class="secno">{label}.</bdi> {title}'
               f'<a class="self-link" href="#{anchor}" aria-label="Permalink for section {label}">§</a></h{level}>{notice}')
    toc.append((len(stack), anchor, label, re.sub(r"<[^>]+>", "", title)))
out.append(body[pos:])
if stack: sys.exit("unclosed sections: " + ", ".join(f["id"] for f in stack))
body = "".join(out)

# ---- 3. examples and figures -------------------------------------------------
ex_n = [0]
def ex_sub(m):
    ex_n[0] += 1
    title = m.group(1)
    return (f'<div class="example" id="example-{ex_n[0]}"><span class="marker">Example {ex_n[0]}'
            f'<span class="marker-title">: {title}</span></span>')
body = re.sub(r'<div class="example" data-title="([^"]*)">', ex_sub, body)
fig_n = [0]
def fig_sub(m):
    fig_n[0] += 1
    return f'<figcaption><span class="figno">Figure {fig_n[0]}.</span> '
body = re.sub(r"<figcaption>", fig_sub, body)

# tables with a "Required" column say so in each row when they stack on a phone
body = re.sub(r'<table class="props">((?:(?!</thead>).)*<th>Required</th>)', r'<table class="props required">\1', body, flags=re.S)

# ---- 4. BCP 14 keywords ------------------------------------------------------
protected = re.compile(r"<pre\b.*?</pre>|<code\b.*?</code>|<svg\b.*?</svg>|<[^>]+>", re.S)
kw = re.compile(r"\b(MUST NOT|MUST|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|REQUIRED|MAY|OPTIONAL)\b")
def wrap_keywords(s):
    res, last = [], 0
    for m in protected.finditer(s):
        res.append(kw.sub(r'<em class="rfc2119">\1</em>', s[last:m.start()]))
        res.append(m.group(0)); last = m.end()
    res.append(kw.sub(r'<em class="rfc2119">\1</em>', s[last:]))
    return "".join(res)
head_end = body.index("</div>\n\n<section id=\"abstract\">")  # keep head matter untouched
body = body[:head_end] + wrap_keywords(body[head_end:])

# ---- 5. table of contents ----------------------------------------------------
def build_toc(entries):
    html, depth = [], 0
    for d, anchor, label, title in entries:
        while depth < d:
            html.append('<ol class="toc">'); depth += 1
        while depth > d:
            html.append('</li></ol>'); depth -= 1
        if html and html[-1] not in ('<ol class="toc">',):
            html.append('</li>')
        html.append(f'<li><a href="#{anchor}"><bdi class="secno">{label}.</bdi> {title}</a>')
    while depth > 0:
        html.append('</li></ol>'); depth -= 1
    return "\n".join(html)
body = body.replace("<!--TOC-->", build_toc(toc))

# ---- 6. validation -----------------------------------------------------------
ids = set(re.findall(r'\bid="([^"]+)"', body))
hrefs = re.findall(r'href="#([^"]+)"', body)
missing = sorted({h for h in hrefs if h not in ids})
dupes = sorted({i for i in re.findall(r'\bid="([^"]+)"', body) if re.findall(r'\bid="%s"' % re.escape(i), body).__len__() > 1})
print(f"parts: {len(parts)}  sections: {len(toc)}  examples: {ex_n[0]}  figures: {fig_n[0]}  keywords wrapped: {body.count('class=\"rfc2119\"')}")
print("missing anchors:", missing or "none")
print("duplicate ids:", dupes or "none")
if missing or dupes:
    sys.exit("document anchor validation failed")

# ---- 7. emit -----------------------------------------------------------------
TITLE = "Agent Graph Trust Protocol (AGTP) 3.0"
DESCRIPTION = ("AGTP 3.0 Editor's Draft: signed experiences, judgments and rules that show how well an agent "
               "did something and let others learn from it. Works with MCP, A2A, AG-UI, ARD and OKF.")
# Ground Sans and Ground Mono come from their own host, so the font files are not copied into this repository.
FONTS = "https://ground.cx/_garden/fonts/ground-hosted.css"

def page(canonical, prefix, content, title=TITLE, description=DESCRIPTION):
    """Render a full document. `prefix` is the relative path back to the site root."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{description}">
<meta name="author" content="Newfoundation">
<meta name="robots" content="index, follow">
<meta name="theme-color" content="#ffffff">
<link rel="canonical" href="{canonical}">
<meta property="og:type" content="article">
<meta property="og:url" content="{canonical}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:site_name" content="AGTP">
<meta name="twitter:card" content="summary">
<link rel="icon" type="image/png" href="{prefix}assets/favicon.png">
<link rel="preconnect" href="https://ground.cx" crossorigin>
<link rel="stylesheet" href="{FONTS}">
<style>
{css}
</style>
</head>
<body>
{content}
</body>
</html>
"""

def write(path, text):
    full = os.path.join(ROOT, *path.split("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as output:
        output.write(text)
    print(f"wrote {path} ({len(text) // 1024} KiB)")

write("index.html", page(SITE, "", body))
if SNAPSHOT:
    path = SNAPSHOT.strip("/")
    write(path + "/index.html", page(f"{SITE}{path}/", "../" * len(path.split("/")), body))

# ---- 8. the page behind https://agtp.cc/v3/terms#... ---------------------------
numbers = {anchor: label for _, anchor, label, _ in toc}
rows = []
for t in json.load(open(os.path.join(BUILD, "terms.json"), encoding="utf-8")):
    if t["section"] not in numbers:
        sys.exit(f'term {t["term"]} points to a missing section: {t["section"]}')
    rows.append(f'<tr id="{t["term"]}"><td><code>{t["term"]}</code></td><td>{t["kind"]}</td><td>{t["text"]}</td>'
                f'<td><a href="{SITE}#{t["section"]}">{numbers[t["section"]]}</a></td></tr>')
terms = f"""<main>
<div class="head"><h1>AGTP 3 terms</h1>
<p class="subtitle">Every identifier that starts with <code>{SITE}v3/terms#</code></p></div>
<p>The meaning of each term is defined in <a href="{SITE}">the AGTP 3.0 specification</a>. This page is a short index.</p>
<div class="table-wrap"><table class="props"><thead><tr><th>Term</th><th>Kind</th><th>Meaning</th><th>Section</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody></table></div>
</main>"""
write("v3/terms.html", page(SITE + "v3/terms", "../", terms, "AGTP 3 terms", "Index of the identifiers defined by AGTP 3."))
