"""Offline structural checks for both site roots, including Vite build outputs."""
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
import os
import re

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / os.environ.get("WEBSITE_DIST", "website")
VAULT = ROOT / os.environ.get("VAULT_DIST", "vault-app")


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path = path
        self.ids = Counter()
        self.labels = set()
        self.fields = []
        self.targets = []
        self.links = []
        self.has_csp = False
        self.unsafe_blank = []
        self.external_fonts = []
        self.inside_label = False
        self.feed(path.read_text())
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        name = attrs.get("id")
        if name:
            self.ids[name] += 1
        if tag == "label":
            self.inside_label = True
            if attrs.get("for"):
                self.labels.add(attrs["for"])
        if tag in ("textarea", "input", "select") and attrs.get("type") != "hidden":
            if not (self.inside_label or attrs.get("aria-label") or attrs.get("aria-labelledby")):
                self.fields.append(name)
        if tag == "dialog" and not attrs.get("aria-labelledby"):
            raise ValueError(f"{self.path} has an unnamed dialog {name}")
        for attr in ("aria-labelledby", "aria-describedby", "for"):
            self.targets.extend(attrs.get(attr, "").split())
        if tag == "meta" and (attrs.get("http-equiv") or "").lower() == "content-security-policy" and attrs.get("content"):
            self.has_csp = True
        if tag == "a" and attrs.get("target") == "_blank":
            rels = set((attrs.get("rel") or "").lower().split())
            if "noopener" not in rels:
                self.unsafe_blank.append(attrs.get("href", ""))
        for attr in ("src", "href"):
            raw_val = attrs.get(attr, "")
            if "fonts.googleapis.com" in raw_val or "fonts.gstatic.com" in raw_val:
                self.external_fonts.append(raw_val)
            url = urlsplit(raw_val)
            if not url.scheme and not url.netloc and (url.path or url.fragment):
                self.links.append(url)

    def handle_endtag(self, tag):
        if tag == "label":
            self.inside_label = False

    def check(self, root, pages):
        errors = [f"duplicate id {k}" for k, v in self.ids.items() if v > 1]
        errors.extend(f"missing target {k}" for k in self.targets if k not in self.ids)
        errors.extend(f"unlabelled control {k}" for k in self.fields if k not in self.labels)
        if not self.has_csp:
            errors.append("missing Content-Security-Policy meta tag")
        errors.extend(f"target=_blank missing rel=noopener ({href})" for href in self.unsafe_blank)
        errors.extend(f"external font request forbidden ({href})" for href in self.external_fonts)
        for url in self.links:
            target = (url.path or self.path.name).lstrip("/") or "index.html"
            if target not in pages and not (root / target).is_file() and not (root / "public" / target).is_file():
                errors.append(f"missing file {target}")
            if url.fragment and target in pages and url.fragment not in pages[target].ids:
                errors.append(f"missing fragment {target}#{url.fragment}")
        if errors:
            raise ValueError(f"{self.path}: {errors}")


for root in (SITE, VAULT):
    paths = [root / "index.html"]
    if root == SITE:
        public = root / "public" if (root / "public").is_dir() else root
        paths += [public / (name + ".html") for name in ("faq", "md", "scanner", "verification")]
    pages = {path.name: Page(path) for path in paths}
    for page in pages.values():
        page.check(root, pages)
    print(f"Checked {len(pages)} pages under {root}")

# Compare the published proof inventories with the same source revision.
proof = (SITE / ("public" if (SITE / "public").is_dir() else "") / "verification.html").read_text()
report = (ROOT / "docs/formal-verification.md").read_text()
audit = (ROOT / "formal/lean/ZkAceFormal/AxiomAudit.lean").read_text()
theorems = re.findall(r"^#print axioms (\S+)", audit, re.M)
symbolic = re.findall(r"function (check_\w+)\(", (ROOT / "contracts/test/ZkAceV2.sym.t.sol").read_text())
if len(theorems) != 56 or len(set(theorems)) != 56 or len(symbolic) != 25 or len(set(symbolic)) != 25:
    raise ValueError("Unexpected public proof counts")
for name, text in [("website", proof), ("report", report)]:
    row = (r"<tr><td>(\d+)</td><td><code>(\w+)</code>" if name == "website"
           else r"^\| (\d+) \| `(\w+)`")
    table = [(int(n), label) for n, label in re.findall(row, text, re.M) if not label.startswith("check_")]
    if sorted(table) != list(enumerate([t.split(".")[-1] for t in theorems], 1)):
        raise ValueError(f"{name} theorem table differs from the ordered audit")
    for expected, pattern in [(theorems, r"'(ZkAceFormal[.\w]+)' (?:depends|does not depend)"),
                              (symbolic, r"\b(check_\w+)\b")]:
        found = re.findall(pattern, text)
        if not expected or sorted(expected) != sorted(found):
            raise ValueError(f"{name} inventory differs from sources: {set(expected) ^ set(found)}")
print(f"Verified publication lists for {len(theorems)} Lean and {len(symbolic)} symbolic checks.")

# Keep public-facing evidence scoped to the audited revision.
public_docs = [ROOT / "README.md", ROOT / "sdk/README.md", ROOT / "vault-app/scripts/fixtures/README.md"]
public_docs.extend(ROOT / ("docs/" + name + ".md") for name in
                   ("audit-scope", "formal-verification", "current-status", "ledger-integration", "testnet-demo", "preview", "SPECIFICATION"))
for file in public_docs:
    body = file.read_text()
    for link in re.findall(r"\]\(([^ )]+)\)", body):
        target = urlsplit(link)
        if not target.scheme and target.path and not (file.parent / target.path).exists():
            raise ValueError(f"{file} links to unavailable source {link}")
for file in [*public_docs, SITE / "index.html", VAULT / "index.html", *public.glob("*.html")]:
    if re.search(r"\b(?:49|57)(?:/\d+)? (?:Lean|theorems)|3,575 LOC|formal/internal|docs/audit/|RetiredRegression|test-safe-guard-fork|verify-deployments-readonly|deploy-and-e2e-v2|docs/security-audit-v1-to-v2",
                 file.read_text(), re.I):
        raise ValueError(f"{file} references stale or nonpublic evidence")
print(f"Checked {len(public_docs)} public guides and release references.")
