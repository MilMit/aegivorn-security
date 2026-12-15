"""Prepare the pinned PHP WebAuthn library for Aegivorn's offline, none-attestation mode."""

import argparse
import pathlib
import re
import shutil

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("upstream", type=pathlib.Path)
parser.add_argument("output", type=pathlib.Path)
args = parser.parse_args()
source = args.upstream / "src"

for entry in source.rglob("*.php"):
    relative = entry.relative_to(source)
    if relative.parts[:2] == ("Attestation", "Format") and entry.stem not in {"FormatBase", "None"}:
        continue
    text = entry.read_text().replace(r"lbuchs\WebAuthn", r"Aegivorn\Security\ThirdParty\WebAuthn")
    text = text.replace(
        "<?php",
        "<?php\n\n// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Library exceptions are caught by the application and never rendered.",
        1,
    )
    text = re.sub(
        r"(namespace [^;]+;)",
        lambda match: match.group(0) + "\n\nif ( ! defined( 'ABSPATH' ) ) { exit; }",
        text,
        count=1,
    )
    if entry.name == "WebAuthn.php":
        text = re.sub(r"^require_once .+;\n", "", text, flags=re.M)
        text = re.sub(r"\$supportedFormats = array\([^;]+\);", "$supportedFormats = array('none');", text, count=1)
        text = re.sub(r"    /\*\*\n     \* Downloads root certificates.*?(?=    // -+\n    // PRIVATE)", "", text, flags=re.S)
        text = re.sub(r"        // Android-SafetyNet:.*?(?=        // 15\.)", "", text, flags=re.S)
        for line in text.splitlines():
            if r"\parse_url(" in line:
                text = text.replace(line, line + " // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Application validates the exact HTTPS origin first.")
    if entry.name == "AttestationObject.php":
        text = "\n".join(line for line in text.split("\n") if "case '" not in line or "case 'none'" in line)
    if entry.name == "FormatBase.php":
        text = re.sub(r"    /\*\*\n     \*\n     \*/\n    public function __destruct\(\).*?(?=    /\*\*\n     \* returns the certificate chain)", "", text, flags=re.S)
    target = args.output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)

shutil.copyfile(args.upstream / "LICENSE", args.output / "LICENSE.txt")
