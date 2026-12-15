#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
version="$(sed -n 's/^ \* Version: //p' aegivorn-security.php)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]]
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT

slug=aegivorn-security
release="$stage/$slug"
mkdir -p "$release" dist
cp -R aegivorn-security.php uninstall.php composer.json composer.lock package.json package-lock.json LICENSE README.md readme.txt CHANGELOG.md SECURITY.md src assets resources languages docs "$release/"
cp THIRD-PARTY-NOTICES.md "$release/docs/"
find "$release" -type f -name '*.php' -print0 | xargs -0 -n1 php -l > /dev/null
find "$release" -type f -exec chmod 0644 {} +
find "$release" -type d -exec chmod 0755 {} +
export TZ=UTC LC_ALL=C
build_time="${SOURCE_DATE_EPOCH:-1797033600}"
find "$release" -exec touch -d "@$build_time" {} +
(
	cd "$stage"
	find "$slug" -type f | sort | zip -q -X -9 "$slug-$version.zip" -@
	unzip -tq "$slug-$version.zip"
)
mv "$stage/$slug-$version.zip" "dist/$slug-$version.zip"
(
	cd dist
	sha256sum "$slug-$version.zip" > "$slug-$version.zip.sha256"
	sha256sum -c "$slug-$version.zip.sha256"
)
