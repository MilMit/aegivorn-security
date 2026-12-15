#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
version="$(sed -n 's/^ \* Version: //p' aegivorn-security.php)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]]

stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
slug=aegivorn-security
bundle="$slug-$version-source"
mkdir -p "$stage/$bundle" dist
cp -R .github .gitignore aegivorn-security.php uninstall.php composer.json composer.lock package.json package-lock.json \
	phpcs.xml.dist phpstan.neon phpunit.xml.dist LICENSE README.md readme.txt CHANGELOG.md SECURITY.md \
	THIRD-PARTY-NOTICES.md src assets resources languages docs tests tools "$stage/$bundle/"
for optional in intelligence github; do
	if [[ -d "$optional" ]]; then cp -R "$optional" "$stage/$bundle/"; fi
done

export TZ=UTC LC_ALL=C
build_time="${SOURCE_DATE_EPOCH:-1797033600}"
find "$stage/$bundle" -exec touch -d "@$build_time" {} +
(
	cd "$stage"
	find "$bundle" -type f ! -path '*/__pycache__/*' | sort | zip -q -X -9 "$bundle.zip" -@
	unzip -tq "$bundle.zip"
)
mv "$stage/$bundle.zip" "dist/$bundle.zip"
(
	cd dist
	sha256sum "$bundle.zip" > "$bundle.zip.sha256"
	sha256sum -c "$bundle.zip.sha256"
)
