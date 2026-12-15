#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
version="$(sed -n 's/^ \* Version: //p' aegivorn-security.php)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]]
owner="${AEGIVORN_GITHUB_OWNER:-}"
[[ -z "$owner" || "$owner" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]]
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT

security="$stage/aegivorn-security"
intel="$stage/aegivorn-intelligence"
mkdir -p "$security/.github/workflows" "$intel/docs" "$intel/resources" dist
cp -R .gitignore aegivorn-security.php uninstall.php composer.json composer.lock package.json package-lock.json \
	phpcs.xml.dist phpstan.neon phpunit.xml.dist LICENSE README.md readme.txt CHANGELOG.md SECURITY.md \
	THIRD-PARTY-NOTICES.md src assets resources languages docs tests tools "$security/"
for workflow in plugin-build plugin-tests dependency-audit codeql; do
	cp ".github/workflows/$workflow.yml" "$security/.github/workflows/"
done
cp -R github/intelligence/. "$intel/"
cp -R intelligence LICENSE CHANGELOG.md "$intel/"
cp resources/advisories.json "$intel/resources/"
cp docs/{threat-intelligence,datasets,github-infrastructure}.md "$intel/docs/"
sed '/Consult the \[threat model\]/s/ Consult.*//' SECURITY.md > "$intel/SECURITY.md"

for repository in aegivorn-security aegivorn-intelligence; do
	cp -R github/shared/.github/. "$stage/$repository/.github/"
	if [[ -n "$owner" ]]; then
		printf '* @%s\n/.github/ @%s\n' "$owner" "$owner" > "$stage/$repository/.github/CODEOWNERS"
	else
		printf '* @OWNER\n/.github/ @OWNER\n' > "$stage/$repository/.github/CODEOWNERS.example"
	fi

	(
		cd "$stage"
		export TZ=UTC LC_ALL=C
		find "$repository" -exec touch -d "@${SOURCE_DATE_EPOCH:-1797033600}" {} +
		find "$repository" -type f ! -path '*/__pycache__/*' ! -path 'aegivorn-security/tools/github-handoff.sh' | sort | zip -q -X -9 "$repository-$version-github-source.zip" -@
		unzip -tq "$repository-$version-github-source.zip"
	)
	mv "$stage/$repository-$version-github-source.zip" dist/
done

(
	cd dist
	sha256sum *-"$version"-github-source.zip > "aegivorn-$version-github-sources.sha256"
	sha256sum -c "aegivorn-$version-github-sources.sha256"
)
