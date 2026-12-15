#!/usr/bin/env bash
set -euo pipefail

project="$(cd "$(dirname "$0")/.." && pwd)"
stage="$(mktemp -d)"
cleanup() {
	if [[ -s "$stage/nginx.pid" ]]; then
		nginx -p "$stage/" -c "$stage/nginx.conf" -s quit || true
	fi
	rm -rf -- "$stage"
}
trap cleanup EXIT

mkdir -p "$stage/site/.git" "$stage/site/wp-content/uploads"
chmod 755 "$stage"
for fixture in .env .git/config wp-config.php.bak db.sql.gz wp-content/uploads/photo.jpg; do
	printf 'Aegivorn test fixture\n' > "$stage/site/$fixture"
done
printf '<?php echo "Aegivorn test fixture";\n' > "$stage/site/wp-content/uploads/fixture.php"
cp "$stage/site/wp-content/uploads/fixture.php" "$stage/site/handler.php"

for engine in apache nginx; do
	php -r 'define("ABSPATH", "/fixture/"); require $argv[1]; echo \Aegivorn\Security\AdminShield\ServerRules::render( $argv[2], "/wp-content/uploads" ), PHP_EOL;' \
		"$project/src/autoload.php" "$engine" > "$stage/$engine.rules"
	test -s "$stage/$engine.rules"
done

docker run --pull never --rm --network none -v "$stage:/fixture:ro" --entrypoint bash wordpress:php8.4-apache -ceu '
	cp -r /fixture/site/. /var/www/html/
	cp /fixture/apache.rules /etc/apache2/conf-enabled/aegivorn-test.conf
	echo "ServerName 127.0.0.1" > /etc/apache2/conf-enabled/fixture-name.conf
	apache2ctl -t
	apache2ctl start
	probe() { curl --fail-with-body --silent --output /dev/null --write-out "%{http_code}" "http://127.0.0.1/$1" || test "$?" -eq 22; }
	for endpoint in .env .git/config wp-config.php.bak db.sql.gz wp-content/uploads/fixture.php; do
		test "$(probe "$endpoint")" = 403
	done
	test "$(probe wp-content/uploads/photo.jpg)" = 200
	test "$(curl -fsS http://127.0.0.1/handler.php)" = "Aegivorn test fixture"
	rm /etc/apache2/conf-enabled/aegivorn-test.conf
	apache2ctl -t
	apache2ctl graceful
	for attempt in {1..20}; do
		if [[ "$(probe wp-content/uploads/fixture.php)" = 200 ]]; then
			echo "PASS Apache syntax, sensitive file denial, scoped PHP restriction and rollback"
			exit 0
		fi
		sleep 0.1
	done
	exit 1
'

port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
cat > "$stage/nginx.conf" <<CONFIG
pid "$stage/nginx.pid";
error_log "$stage/nginx-error.log";
events {}
http {
	access_log off;
	client_body_temp_path "$stage/client-body";
	proxy_temp_path "$stage/proxy";
	fastcgi_temp_path "$stage/fastcgi";
	uwsgi_temp_path "$stage/uwsgi";
	scgi_temp_path "$stage/scgi";
	server {
		listen 127.0.0.1:$port;
		root "$stage/site";
		include "$stage/nginx.rules";
		location / { try_files \$uri =404; }
	}
}
CONFIG
nginx -t -p "$stage/" -c "$stage/nginx.conf"
nginx -p "$stage/" -c "$stage/nginx.conf"
probe_nginx() { curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/$1"; }
for endpoint in .env .git/config wp-config.php.bak db.sql.gz wp-content/uploads/fixture.php; do
	test "$(probe_nginx "$endpoint")" = 403
done
test "$(probe_nginx wp-content/uploads/photo.jpg)" = 200
: > "$stage/nginx.rules"
nginx -t -p "$stage/" -c "$stage/nginx.conf"
nginx -p "$stage/" -c "$stage/nginx.conf" -s reload
for attempt in {1..20}; do
	if [[ "$(probe_nginx wp-content/uploads/fixture.php)" = 200 ]]; then
		echo "PASS Nginx syntax, sensitive file denial, scoped PHP-path restriction and rollback"
		exit 0
	fi
	sleep 0.1
done
exit 1
