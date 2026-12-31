#!/usr/bin/env python3
"""Build the Klyvren website into site-build/ from site/ and docs/.

Uses only the Python standard library, so there is nothing to install and no
package to trust. The pages are generated from the Markdown files named in
PAGES, so the website and the documentation in the repository cannot drift apart.

    python tools/build_site.py            # writes site-build/
    python tools/build_site.py --check    # builds into a temporary folder and checks links

The output works from the address https://utsavs26.github.io/Klyvren/ and from any
other folder, because every link is relative.
"""

import argparse
import base64
import hashlib
import html
import json
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DOCS = ROOT / "docs"
REPOSITORY = "https://github.com/UTSAVS26/Klyvren"
BLOB = REPOSITORY + "/blob/main/"
SITE_ADDRESS = "https://utsavs26.github.io/Klyvren/"

CODE_LANGUAGES = {"cli": "Command line", "python": "Python", "rust": "Rust"}

# Page list, menu order and the words on the landing page: site/content.json.
CONTENT = json.loads((SITE / "content.json").read_text(encoding="utf-8"))
SECTIONS = CONTENT["sections"]
PAGES = [(page["slug"], ROOT / page["source"], page["section"], page["label"]) for page in CONTENT["pages"]]


def discover():
    """Every document in docs/ that is neither listed nor kept off the site becomes a page in the
    "More" section, so a new document shows up on its own. Its title is its first heading and its
    address is its file name. Add it to site/content.json to choose its section, label and place."""
    known = {page["source"] for page in CONTENT["pages"]} | set(CONTENT["not_on_site"])
    found = []
    for document in sorted(DOCS.glob("*.md")):
        relative = "docs/" + document.name
        if relative in known:
            continue
        heading = re.search(r"^#\s+(.+)$", document.read_text(encoding="utf-8"), re.M)
        label = heading.group(1).strip() if heading else document.stem.replace("_", " ").title()
        found.append((re.sub(r"[^a-z0-9]+", "-", document.stem.lower()).strip("-"), document, "More", label))
    return found


PAGES = PAGES + discover()
if any(page[2] == "More" for page in PAGES):
    SECTIONS = SECTIONS + ["More"]
STATS = CONTENT["stats"]
CARDS = CONTENT["cards"]
MARQUEE = CONTENT["marquee"]


# ---------------------------------------------------------------- Markdown

def slugify(text):
    text = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return text or "section"


class Converter:
    """A small converter for the Markdown used in docs/: headings, paragraphs, lists,
    tables, block quotes and fenced code. Consecutive fenced blocks tagged cli, python
    and rust become one block with tabs."""

    def __init__(self, source_name, link_map):
        self.source_name = source_name
        self.link_map = link_map
        self.headings = []  # (level, number or None, text, id)
        self.plain = []  # plain text per section, for search

    # inline ---------------------------------------------------------------
    def link(self, target):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            return target
        path, _, anchor = target.partition("#")
        name = pathlib.PurePosixPath(path).name
        if name in self.link_map:
            return self.link_map[name] + ("#" + anchor if anchor else "")
        clean = path
        while clean.startswith("../"):
            clean = clean[3:]
        if clean.startswith("./"):
            clean = clean[2:]
        if not clean.startswith("docs/") and name.endswith(".md") and name not in ("README.md", "SECURITY.md", "CHANGELOG.md"):
            clean = "docs/" + clean
        return BLOB + clean + ("#" + anchor if anchor else "")

    def inline(self, text):
        stash = []

        def keep_code(match):
            stash.append("<code>" + html.escape(match.group(1)) + "</code>")
            return "\x00%d\x00" % (len(stash) - 1)

        text = re.sub(r"`([^`]+)`", keep_code, text)
        text = html.escape(text, quote=False)
        text = re.sub(r"&lt;(https?://[^\s&]+)&gt;", lambda m: '<a href="%s">%s</a>' % (m.group(1), m.group(1)), text)
        text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
                      lambda m: '<a href="%s">%s</a>' % (html.escape(self.link(html.unescape(m.group(2)))), m.group(1)), text)
        text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"\x00(\d+)\x00", lambda m: stash[int(m.group(1))], text)
        return text

    # code -----------------------------------------------------------------
    def code_html(self, language, body):
        lines = body.split("\n")
        shown = []
        copy = []
        for line in lines:
            escaped = html.escape(line, quote=False)
            if language == "cli" or language == "":
                if line.startswith("$ "):
                    shown.append('<span class="pr">$ </span>' + html.escape(line[2:], quote=False))
                    copy.append(line[2:])
                    continue
                if line.lstrip().startswith("#"):
                    shown.append('<span class="c">' + escaped + "</span>")
                    continue
                if line.startswith("klyvren: "):
                    shown.append('<span class="e">' + escaped + "</span>")
                    continue
                copy.append(line)
                shown.append(escaped)
            else:
                marker = "//" if language == "rust" else "#"
                if line.lstrip().startswith(marker):
                    shown.append('<span class="c">' + escaped + "</span>")
                else:
                    shown.append(escaped)
                    copy.append(line[2:] if line.startswith("$ ") else line)
        text = "\n".join(copy).strip("\n")
        return (
            '<div class="code"><div class="top"><span class="dot"></span><span class="dot y"></span><span class="dot g"></span>'
            '<button type="button" class="copy" data-copy="%s">Copy</button></div><pre><code>%s</code></pre></div>'
            % (html.escape(text, quote=True), "\n".join(shown))
        )

    def tabs_html(self, group, group_id):
        buttons = []
        panels = []
        for position, (language, body) in enumerate(group):
            tab_id = "%s-%s" % (group_id, language)
            buttons.append(
                '<button type="button" role="tab" id="tab-%s" aria-controls="panel-%s" data-lang="%s" aria-selected="%s">%s</button>'
                % (tab_id, tab_id, language, "true" if position == 0 else "false", CODE_LANGUAGES[language])
            )
            panels.append(
                '<div role="tabpanel" id="panel-%s" aria-labelledby="tab-%s" data-lang="%s"%s>%s</div>'
                % (tab_id, tab_id, language, "" if position == 0 else " hidden", self.code_html(language, body))
            )
        return '<div class="tabset"><div class="tablist" role="tablist" aria-label="Language">%s</div>%s</div>' % ("".join(buttons), "".join(panels))

    # blocks ---------------------------------------------------------------
    def convert(self, markdown):
        lines = markdown.split("\n")
        tokens = []
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            if line.startswith("```"):
                language = line[3:].strip()
                body = []
                i += 1
                while i < len(lines) and not lines[i].startswith("```"):
                    body.append(lines[i])
                    i += 1
                i += 1
                tokens.append(("code", language, "\n".join(body)))
                continue
            heading = re.match(r"^(#{1,4})\s+(.*)$", line)
            if heading:
                tokens.append(("heading", len(heading.group(1)), heading.group(2).strip()))
                i += 1
                continue
            if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|\s*$", lines[i + 1]):
                rows = []
                while i < len(lines) and lines[i].startswith("|"):
                    rows.append([cell.strip() for cell in lines[i].strip().strip("|").split("|")])
                    i += 1
                tokens.append(("table", rows[0], rows[2:]))
                continue
            if line.startswith(">"):
                quote = []
                while i < len(lines) and lines[i].startswith(">"):
                    quote.append(lines[i][1:].strip())
                    i += 1
                tokens.append(("quote", " ".join(quote)))
                continue
            if re.match(r"^(\s*)([-*]|\d+\.)\s+", line):
                items = []
                ordered = bool(re.match(r"^\s*\d+\.", line))
                while i < len(lines) and re.match(r"^(\s*)([-*]|\d+\.)\s+", lines[i]):
                    items.append(re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i]))
                    i += 1
                    while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                        items[-1] += " " + lines[i].strip()
                        i += 1
                tokens.append(("list", ordered, items))
                continue
            paragraph = []
            while i < len(lines) and lines[i].strip() and not lines[i].startswith(("```", "#", "|", ">")) \
                    and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                paragraph.append(lines[i].strip())
                i += 1
            tokens.append(("paragraph", " ".join(paragraph)))

        title = self.source_name
        lead = ""
        out = []
        section_text = []
        group_count = 0
        index = 0
        while index < len(tokens):
            token = tokens[index]
            kind = token[0]
            if kind == "heading" and token[1] == 1 and title == self.source_name:
                title = token[2]
                index += 1
                if index < len(tokens) and tokens[index][0] == "paragraph":
                    lead = self.inline(tokens[index][1])
                    index += 1
                continue
            if kind == "heading":
                level, text = token[1], token[2]
                number = None
                match = re.match(r"^(\d+)\.\s+(.*)$", text)
                if match and level == 2:
                    number, text = match.group(1), match.group(2)
                anchor = slugify(text)
                self.headings.append((level, number, text, anchor))
                self.plain.append([text, ""])
                if level == 2 and number:
                    out.append('<h2 id="%s"><span class="no">%s</span>%s</h2>' % (anchor, number, self.inline(text)))
                else:
                    out.append('<h%d id="%s">%s</h%d>' % (level, anchor, self.inline(text), level))
            elif kind == "paragraph":
                out.append("<p>%s</p>" % self.inline(token[1]))
                self.note(token[1])
            elif kind == "quote":
                out.append('<div class="callout"><p>%s</p></div>' % self.inline(token[1]))
                self.note(token[1])
            elif kind == "list":
                tag = "ol" if token[1] else "ul"
                out.append("<%s>%s</%s>" % (tag, "".join("<li>%s</li>" % self.inline(item) for item in token[2]), tag))
                self.note(" ".join(token[2]))
            elif kind == "table":
                head = "".join("<th>%s</th>" % self.inline(cell) for cell in token[1])
                labels = [re.sub(r"[`*<>\"&]", "", cell) for cell in token[1]]
                body = "".join(
                    "<tr>%s</tr>" % "".join(
                        '<td data-label="%s">%s</td>' % (labels[index] if index < len(labels) else "", self.inline(cell))
                        for index, cell in enumerate(row))
                    for row in token[2])
                out.append('<div class="tablewrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (head, body))
            elif kind == "code":
                if token[1] in CODE_LANGUAGES:
                    group = [(token[1], token[2])]
                    while index + 1 < len(tokens) and tokens[index + 1][0] == "code" and tokens[index + 1][1] in CODE_LANGUAGES \
                            and tokens[index + 1][1] not in [g[0] for g in group]:
                        index += 1
                        group.append((tokens[index][1], tokens[index][2]))
                    group_count += 1
                    out.append(self.tabs_html(group, "g%d" % group_count) if len(group) > 1 else self.code_html(group[0][0], group[0][1]))
                else:
                    out.append(self.code_html(token[1], token[2]))
            index += 1
        return title, lead, "\n".join(out)

    def note(self, text):
        if self.plain:
            self.plain[-1][1] += " " + re.sub(r"[`*\[\]]|\([^)]*\)", "", text)


# ---------------------------------------------------------------- pages

def version():
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "([^"]+)"', text, re.M).group(1)


def theme_script():
    return "try{var t=localStorage.getItem('klyvren-theme');if(t)document.documentElement.setAttribute('data-theme',t)}catch(e){}"


def head(title, description, root_path, page_path=None):
    if len(description) > 200:
        description = description[:200].rsplit(" ", 1)[0].rstrip(",.;:") + "\u2026"
    script = theme_script()
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    policy = ("default-src 'none'; img-src 'self'; media-src 'self'; style-src 'self'; script-src 'self' 'sha256-%s'; "
              "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'" % digest)
    share = ""
    if page_path is not None:
        address = SITE_ADDRESS + page_path
        text = html.escape(description, quote=True)
        name = html.escape(title, quote=True)
        share = (
            '<link rel="canonical" href="%s">\n<meta name="theme-color" content="#0c0a14">\n'
            '<meta property="og:type" content="website">\n<meta property="og:site_name" content="Klyvren">\n'
            '<meta property="og:title" content="%s">\n<meta property="og:description" content="%s">\n'
            '<meta property="og:url" content="%s">\n<meta property="og:image" content="%sassets/social-preview.png">\n'
            '<meta property="og:image:width" content="1280">\n<meta property="og:image:height" content="640">\n'
            '<meta property="og:image:alt" content="Klyvren: encrypt, sign and open files without guessing the settings">\n'
            '<meta name="twitter:card" content="summary_large_image">\n<meta name="twitter:title" content="%s">\n'
            '<meta name="twitter:description" content="%s">\n<meta name="twitter:image" content="%sassets/social-preview.png">\n'
            % (address, name, text, address, SITE_ADDRESS, name, text, SITE_ADDRESS)
        )
    return (
        '<!doctype html>\n<html lang="en" data-theme="dark">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="%s">\n'
        '<meta name="root" content="%s">\n<meta name="description" content="%s">\n<title>%s</title>\n'
        '%s<link rel="icon" href="%sassets/logo.png">\n<link rel="stylesheet" href="%sassets/style.css">\n'
        '<script>%s</script>\n</head>\n'
        % (policy, root_path, html.escape(description, quote=True), html.escape(title), share, root_path, root_path, script)
    )


def bar(root_path, current, current_slug=None):
    def link(label, href, key):
        mark = ' aria-current="page"' if current == key else ""
        return '<a href="%s"%s>%s</a>' % (href, mark, label)

    theme_switch = ('<div class="switch" role="group" aria-label="Colour theme"><button type="button" data-theme-set="dark" aria-pressed="true">Dark</button>'
                    '<button type="button" data-theme-set="light" aria-pressed="false">Light</button></div>')
    brand = '<a class="brand" href="%s"><span class="mark"><img src="%sassets/logo.png" alt=""></span>Klyvren</a>' % (root_path, root_path)
    header = (
        '<header class="bar t">%s'
        '<nav aria-label="Main">%s%s%s<a href="%sreleases">Releases <span aria-hidden="true">&#8599;</span></a></nav>'
        '<div class="right"><button type="button" class="search-open" data-search-open>Search <kbd>Ctrl K</kbd></button>'
        '<span class="pill">v%s</span>%s<a class="github" href="%s">GitHub</a>'
        '<button type="button" class="menu-button" data-menu-open aria-label="Open the menu" aria-expanded="false" aria-controls="drawer">'
        '<span></span><span></span><span></span></button></div><div class="progress"></div></header>'
        % (brand, link("Home", root_path, "home"), link("Docs", root_path + "docs/install/", "docs"),
           link("Security", root_path + "docs/security/", "security"), REPOSITORY + "/", version(), theme_switch, REPOSITORY)
    )
    drawer = (
        '<div class="drawer" id="drawer" aria-hidden="true"><div class="drawer-top">%s'
        '<button type="button" class="menu-close" data-menu-close aria-label="Close the menu">&times;</button></div>'
        '<div class="drawer-body"><nav class="drawer-main" aria-label="Main">%s%s%s'
        '<a href="%sreleases">Releases <span aria-hidden="true">&#8599;</span></a>'
        '<a href="%s">GitHub <span aria-hidden="true">&#8599;</span></a></nav>'
        '<div class="drawer-theme"><span>Colour theme</span>%s</div>'
        '<h4>Documentation</h4>%s</div></div>'
        % (brand, link("Home", root_path, "home"), link("Docs", root_path + "docs/install/", "docs"),
           link("Security", root_path + "docs/security/", "security"), REPOSITORY + "/", REPOSITORY, theme_switch,
           sidebar(PAGES, current_slug, root_path))
    )
    return header + drawer


SEARCH_SHEET = (
    '<div class="sheet" id="sheet" role="dialog" aria-modal="true" aria-label="Search the documentation">'
    '<div class="box"><input type="search" placeholder="Search the documentation" aria-label="Search"><ul></ul></div></div>'
)


def footer(root_path):
    return ('<footer class="t"><span>MIT OR Apache-2.0</span><a href="%sdocs/threat-model/">Threat model</a>'
            '<a href="%sdocs/security/">Security policy</a><a href="%s/discussions">Discussions &#8599;</a>'
            '<a href="%s/releases">Releases &#8599;</a></footer>' % (root_path, root_path, REPOSITORY, REPOSITORY))


def atmosphere():
    return ('<div class="atmos" aria-hidden="true"><div class="blob b1"></div><div class="blob b2"></div></div>'
            '<div class="torch" aria-hidden="true"><i class="light"></i><i class="grid"></i></div>')


def landing():
    root_path = "./"
    stats = "".join(
        '<div class="glow stat reveal"><div class="num"><span class="count" data-n="%s"></span>%s</div><div class="what">%s</div><div class="sub2">%s</div></div>'
        % (item["number"], item["suffix"], item["what"], item["sub"]) for item in STATS
    )
    cards = "".join(
        '<div class="glow card reveal"><div class="n">%d</div><h3>%s</h3><p>%s</p></div>' % (n, card["title"], card["body"])
        for n, card in enumerate(CARDS, 1)
    )
    marquee = "".join('<span><b>%s</b><i aria-hidden="true">&#9670;</i></span>' % item for item in MARQUEE * 2)
    pip_command = "pip install klyvren"
    cargo_command = "cargo install klyvren-cli --version %s" % version()
    body = (
        head("Klyvren: encrypt, sign and open files without guessing the settings",
             "Klyvren is an open-source toolkit for Rust, Python and the command line. One sealed file format, one short error, no way to hold it wrong.",
             root_path, "")
        + '<body class="t"><a class="skip" href="#main">Skip to the content</a>' + atmosphere() + bar(root_path, "home") + '<main id="main">'
        '<section class="hero"><div class="intro">'
        '<div class="badge pop"><b>NEW</b>Release candidate: interface and file format frozen</div>'
        '<h1 class="rise">Encrypt, sign and open files <span class="shimmer">without guessing</span> the settings.</h1>'
        '<p class="lead rise">Klyvren is an open-source toolkit for Rust, Python and the command line. One sealed file format, one short error, no way to hold it wrong.</p>'
        '<div class="cta rise"><a class="btn-p" href="docs/seal-and-open/">Get started &rarr;</a><a class="btn-s" href="docs/install/">Install</a></div>'
        '<div class="ring rise"><div class="install" id="install" data-pip="%s" data-cargo="%s">'
        '<div class="tabs" role="tablist" aria-label="Install with"><button type="button" role="tab" data-name="pip" aria-selected="true">pip</button>'
        '<button type="button" role="tab" data-name="cargo" aria-selected="false">cargo</button><span>Install</span></div>'
        '<div class="line"><span class="p">$</span><span id="install-text">%s</span><span class="caret"></span>'
        '<button type="button" class="copy" id="install-copy" data-copy="%s">Copy</button></div></div></div></div>'
        '<div class="demo rise"><div class="window tryit" id="tryit"><div class="top"><span class="dot"></span><span class="dot y"></span><span class="dot g"></span>'
        '<span class="title">try it: your secret, sealed in the page</span></div>'
        '<div class="field"><label for="secret">Your file</label><input id="secret" maxlength="40" value="DATABASE_URL=postgres://app@db/prod" autocomplete="off" spellcheck="false"></div>'
        '<div class="view" id="tryit-view" aria-live="polite"></div><div class="actions" id="tryit-actions"></div></div>'
        '<p class="fine">An illustration made in this page, not the real program. The real one is in the video below.</p></div></section>'
        '<div class="strip" aria-hidden="true"><div class="marquee">%s</div></div>'
        '<section class="section reveal"><h2>See the <span class="shimmer">real thing</span></h2>'
        '<p class="sub">A real session on a .env file: seal it, look at the bytes, open it, change one byte.</p>'
        '<video class="video" src="assets/klyvren-demo.mp4" poster="assets/poster.jpg" autoplay muted loop playsinline preload="auto" aria-label="Recorded demonstration of sealing, inspecting and opening a file"></video></section>'
        '<section class="section"><div class="row">%s</div></section>'
        '<section class="section"><div class="row">%s</div></section>'
        '<section class="section reveal"><div class="glow honest"><div><h4>What it protects</h4><ul>'
        '<li>Files and messages at rest and in transit</li><li>Against wrong keys, edited files and replayed signatures</li>'
        '<li>Fuzzed with about 2.2 billion inputs, no crash</li></ul></div><div><h4>What it does not do</h4><ul>'
        '<li>It is not a network protocol or a key server</li><li>It does not hide that a file exists or how big it is</li>'
        '<li>Not independently reviewed yet: see the <a href="docs/threat-model/">threat model</a></li></ul></div></div></section>'
        '</main>%s%s<script src="assets/site.js"></script></body></html>\n'
        % (pip_command, cargo_command, pip_command, pip_command, marquee, stats, cards, footer(root_path), SEARCH_SHEET)
    )
    return body


def sidebar(pages, current_slug, root_path):
    out = []
    for section in SECTIONS:
        out.append("<h5>%s</h5>" % section)
        for slug, _source, page_section, label in pages:
            if page_section != section:
                continue
            mark = ' aria-current="page"' if slug == current_slug else ""
            out.append('<a href="%sdocs/%s/"%s>%s</a>' % (root_path, slug, mark, label))
    return '<nav class="side" aria-label="Documentation">%s</nav>' % "".join(out)


def doc_page(position, pages, link_map):
    slug, source, section, label = pages[position]
    converter = Converter(label, link_map)
    title, lead, content = converter.convert(source.read_text(encoding="utf-8"))
    root_path = "../../"
    toc = []
    counter = 0
    for level, number, text, anchor in converter.headings:
        if level != 2:
            continue
        counter += 1
        toc.append('<a href="#%s"><span class="no">%s</span><span>%s</span></a>' % (anchor, number or counter, html.escape(text)))
    previous = pages[position - 1] if position > 0 else None
    following = pages[position + 1] if position + 1 < len(pages) else None
    pager = '<div class="pn">%s%s</div>' % (
        '<a class="glow prev" href="../%s/">&larr; Previous<b>%s</b></a>' % (previous[0], previous[3]) if previous else "<span></span>",
        '<a class="glow next" href="../%s/">Next &rarr;<b>%s</b></a>' % (following[0], following[3]) if following else "",
    )
    if section == "Guides":
        tag = "Guide %d of %d" % (sum(1 for p in pages[: position + 1] if p[2] == section), sum(1 for p in pages if p[2] == section))
    else:
        tag = section
    has_tabs = "tabset" in content
    language_note = ('<div class="lang">Showing: <b id="lang-label">Command line</b><br>Switch with the tabs above the code.</div>' if has_tabs else "")
    page = (
        head("%s | Klyvren" % title, re.sub(r"<[^>]+>", "", lead) or title, root_path, "docs/%s/" % slug)
        + '<body class="t"><a class="skip" href="#main">Skip to the content</a>' + atmosphere() + bar(root_path, "docs", slug)
        + '<div class="docs-wrap layer"><div class="docs">' + sidebar(pages, slug, root_path)
        + '<main class="content" id="main"><div class="crumbs"><a href="%sdocs/install/">Docs</a><span>&rsaquo;</span><span>%s</span><span>&rsaquo;</span>'
          '<span class="here">%s</span><span class="tag">%s</span></div><h1>%s</h1><p class="leadp">%s</p><article class="prose">%s</article>%s</main>'
          % (root_path, section, html.escape(label), tag, html.escape(title), lead, content, pager)
        + '<aside class="toc" aria-label="On this page"><h5>On this page</h5>%s%s</aside></div></div>' % ("".join(toc), language_note)
        + footer(root_path) + SEARCH_SHEET + '<script src="%sassets/site.js"></script></body></html>\n' % root_path
    )
    entries = [{"url": "docs/%s/" % slug, "title": label, "heading": "", "text": re.sub(r"<[^>]+>", "", lead)[:200]}]
    for heading, text in converter.plain:
        entries.append({"url": "docs/%s/#%s" % (slug, slugify(heading)), "title": label, "heading": heading, "text": text.strip()[:200]})
    return slug, page, entries


def build(destination):
    if destination.exists():
        # Empty the folder but keep the folder itself, so a preview server running inside it keeps working.
        for child in destination.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SITE / "assets", destination / "assets")
    shutil.copy2(ROOT / "assets" / "klyvren-demo.mp4", destination / "assets" / "klyvren-demo.mp4")
    link_map = {pathlib.Path(source).name: "../%s/" % slug for slug, source, _s, _l in PAGES}
    for _slug, source, _s, _l in PAGES:
        if not source.exists():
            raise SystemExit("missing source file: %s" % source)
    (destination / "index.html").write_text(landing(), encoding="utf-8", newline="\n")
    search = []
    for position in range(len(PAGES)):
        slug, page, entries = doc_page(position, PAGES, link_map)
        folder = destination / "docs" / slug
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "index.html").write_text(page, encoding="utf-8", newline="\n")
        search.extend(entries)
    (destination / "docs" / "index.html").write_text(
        '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0; url=install/"><title>Klyvren docs</title><a href="install/">Install</a>\n',
        encoding="utf-8", newline="\n")
    (destination / "search.json").write_text(json.dumps(search, ensure_ascii=False), encoding="utf-8", newline="\n")
    (destination / ".nojekyll").write_text("", encoding="utf-8")
    addresses = [SITE_ADDRESS] + [SITE_ADDRESS + "docs/%s/" % page_slug for page_slug, _s, _p, _l in PAGES]
    (destination / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n%s</urlset>\n'
        % "".join("<url><loc>%s</loc></url>\n" % address for address in addresses), encoding="utf-8", newline="\n")
    (destination / "robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: %ssitemap.xml\n" % SITE_ADDRESS, encoding="utf-8", newline="\n")
    (destination / "404.html").write_text(
        head("Page not found | Klyvren", "Page not found", "/Klyvren/") + '<body class="t"><main class="section"><h1>Page not found</h1>'
        '<p><a href="/Klyvren/">Back to the Klyvren home page</a></p></main></body></html>\n', encoding="utf-8", newline="\n")


def check_figures():
    """Fail if a figure on the landing page no longer appears in the document that states it."""
    problems = []
    for item in STATS:
        source = item.get("checked_in")
        if source and item["number"] not in (ROOT / source).read_text(encoding="utf-8"):
            problems.append("figure %s is not in %s any more" % (item["number"], source))
    for problem in problems:
        print("FAIL", problem)
    return not problems


def check(destination):
    """Fail if a page links to a file or an anchor that does not exist."""
    problems = []
    ids = {}
    pages = list(destination.rglob("*.html"))
    for page in pages:
        text = page.read_text(encoding="utf-8")
        ids[page] = set(re.findall(r'\sid="([^"]+)"', text))
    for page in pages:
        text = page.read_text(encoding="utf-8")
        for target in re.findall(r'(?:href|src)="([^"]+)"', text):
            if target.startswith(("http://", "https://", "mailto:", "data:", "/Klyvren/")):
                continue
            path, _, anchor = target.partition("#")
            resolved = (page.parent / path) if path else page
            if resolved.is_dir():
                resolved = resolved / "index.html"
            if not resolved.exists():
                problems.append("%s: missing %s" % (page.relative_to(destination), target))
            elif anchor and resolved.suffix == ".html" and anchor not in ids.get(resolved, set()):
                problems.append("%s: missing anchor %s" % (page.relative_to(destination), target))
    for problem in problems:
        print("FAIL", problem)
    return not problems


def main():
    parser = argparse.ArgumentParser(description="Build the Klyvren website.")
    parser.add_argument("--check", action="store_true", help="build into a temporary folder and check every link")
    arguments = parser.parse_args()
    if arguments.check:
        with tempfile.TemporaryDirectory() as folder:
            target = pathlib.Path(folder) / "site-build"
            build(target)
            ok = check(target) and check_figures()
        print("links ok" if ok else "links broken")
        return 0 if ok else 1
    target = ROOT / "site-build"
    build(target)
    print("built", target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
