#!/usr/bin/env bash
set -euo pipefail

core_archive="$(realpath "${1:?Provide a local WordPress tar.gz}")"
wp_cli="$(realpath "${2:?Provide a local WP-CLI PHAR}")"
project="$(cd "$(dirname "$0")/.." && pwd)"
plugin_archive="$(realpath "${3:?Provide a built Aegivorn ZIP}")"
stage="$(mktemp -d)"
signing_stage="$(mktemp -d)"
network="aegivorn-offline-${stage##*.}"
database="$network-db"
cleanup() {
	docker rm -f "$database" >/dev/null 2>&1 || true
	docker network rm "$network" >/dev/null 2>&1 || true
	rm -rf -- "$stage"
	rm -rf -- "$signing_stage"
}
trap cleanup EXIT
mkdir "$stage/site"
mkdir -m 700 "$stage/private"
tar -xzf "$core_archive" -C "$stage/site" --strip-components=1
cp "$wp_cli" "$stage/wp-cli.phar"
cp "$plugin_archive" "$stage/plugin.zip"
export PYTHONDONTWRITEBYTECODE=1
intel="$project/intelligence/aegivorn_intel.py"
if [[ -f "$intel" ]]; then
	python3 "$intel" prepare "$project/resources/advisories.json" "$signing_stage/draft" --version 2 > /dev/null
	python3 "$intel" keygen "$signing_stage/test.key" > "$stage/intelligence.pub"
	approved="$(sha256sum "$signing_stage/draft/body.json" | cut -d ' ' -f1)"
	python3 "$intel" sign "$signing_stage/draft/body.json" "$signing_stage/test.key" "$stage/intelligence.agip" --approved-sha256 "$approved" > /dev/null
else
	cp "$project/tests/fixtures/intelligence.agip" "$project/tests/fixtures/intelligence.pub" "$stage/"
fi
docker network create --internal "$network" >/dev/null
test "$(docker network inspect --format '{{.Internal}}' "$network")" = true
docker run --pull never --rm -d --name "$database" --network "$network" --network-alias database \
	-e MARIADB_DATABASE=offline -e MARIADB_USER=offline -e MARIADB_PASSWORD=offline-local-test \
	-e MARIADB_RANDOM_ROOT_PASSWORD=1 mariadb:11.4 >/dev/null
for attempt in {1..30}; do
	if docker exec "$database" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then
		break
	fi
	sleep 1
done
docker run --pull never --rm --network "$network" --user "$(id -u):$(id -g)" --entrypoint bash -v "$stage:/lab" -v "$project:/project:ro" \
	-w /lab/site wordpress:php8.3-apache -ceu '
	wp() { php /lab/wp-cli.phar --allow-root "$@"; }
	php -r '\''$s = @stream_socket_client("tcp://192.0.2.1:443", $code, $error, 0.5); if (is_resource($s)) {exit(1);} echo "PASS Egress probe cannot connect from the Docker internal network\n";'\''
	wp config create --dbname=offline --dbuser=offline --dbpass=offline-local-test --dbhost=database --skip-check
	wp config set AEGIVORN_TEST_ENVIRONMENT true --raw
	wp config set WP_HTTP_BLOCK_EXTERNAL true --raw
	wp config set DISABLE_WP_CRON true --raw
	wp config set AEGIVORN_PRIVATE_DIRECTORY /lab/private
	wp core install --url=http://aegivorn-offline.test --title="Aegivorn offline QA" --admin_user=qaadmin --admin_email=qa@example.test --admin_password=aegivorn-disposable-offline --skip-email
	wp plugin install /lab/plugin.zip --activate
	wp eval-file /project/tests/integration.php
	wp eval-file /project/tests/extensions.php
	wp eval-file /project/tests/scans.php
	wp eval-file /project/tests/parity.php
	wp eval-file /project/tests/antivirus.php
	wp eval-file /project/tests/firewall-traffic.php
	wp eval-file /project/tests/intelligence.php /lab/intelligence.agip /lab/intelligence.pub
	wp eval-file /project/tests/github-feed.php
	'
