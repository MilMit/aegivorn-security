"""Render Pages from the admitted release without frontend API calls."""

from html import escape
import re
from aegivorn_threat_feed.publisher import write_new


def render(manifest, repository, output, local_assets=False):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/aegivorn-intelligence', repository):
        raise ValueError('Invalid GitHub Pages repository')
    tag = manifest['tag']
    base = '.' if local_assets else f'https://github.com/{repository}/releases/download/{tag}'
    source = escape(manifest['source'])
    license_name = escape(manifest['license'])
    created = escape(manifest['created'])
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegivorn Threat Intelligence</title><link rel="stylesheet" href="style.css"></head>
<body><main><header><p>Aegivorn Security</p><h1>Threat Intelligence</h1></header>
<section class="metrics" aria-label="Published dataset">
<div><strong>{manifest['version']}</strong><span>Dataset version</span></div>
<div><strong>{manifest['advisory_ranges']}</strong><span>Advisory ranges</span></div>
<div><strong>{manifest['advisory_identifiers']}</strong><span>Distinct advisories</span></div>
<div><strong>Verified</strong><span>Manifest and AGIP signatures</span></div></section>
<section class="card"><h2>Advisory pack</h2><dl><dt>Source</dt><dd>{source}</dd>
<dt>License</dt><dd>{license_name}</dd><dt>Dataset date</dt><dd><time>{created}</time></dd>
<dt>Detection engine</dt><dd>Exact product and version interval</dd></dl>
<a class="button" href="{base}/vulnerabilities.agip">Download AGIP</a>
<a href="{base}/SHA256SUMS">Checksums</a> <a href="{base}/manifest.json">Signed manifest</a>
<a href="{base}/manifest.sig">Signature</a></section></main></body></html>"""
    css = """*{box-sizing:border-box}body{margin:0;background:#f6f1ff;color:#24163a;font:1rem/1.6 system-ui,sans-serif}
main{width:min(100% - 2rem,66rem);margin:3rem auto}header,.card,.metrics div{padding:1.55rem;border-radius:1.25rem}
header{background:#28174c;color:#fff}header p{margin:0;color:#e3c9ff}h1{font-size:clamp(2rem,5vw,3.8rem);margin:.1rem 0}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:1rem;margin:1rem 0}
.metrics div,.card{background:#fff;border:1px solid #e1d4f4}.metrics strong{display:block;color:#54279a;font-size:1.7rem}
dl{display:grid;grid-template-columns:auto 1fr;gap:.45rem 1rem;margin-bottom:1.5rem}dd{margin:0}a{color:#51258e;margin-inline-end:.65rem}
.button{display:inline-block;background:#54279a;color:#fff;padding:.55rem .95rem;border-radius:.65rem}a:focus-visible{outline:2px solid #54279a;outline-offset:4px}"""
    output.mkdir()
    write_new(output / 'index.html', page.encode())
    write_new(output / 'style.css', css.encode())
