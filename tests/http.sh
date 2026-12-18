#!/usr/bin/env bash
set -euo pipefail

site="${AEGIVORN_TEST_URL:?Point to a disposable local WordPress site}"
user="${AEGIVORN_TEST_USER:?Set the local test administrator}"
password="${AEGIVORN_TEST_PASSWORD:?Set the local test password}"
case "$site" in
	http://127.0.0.1:*|http://localhost:*) ;;
	*) printf '%s\n' 'The HTTP test requires a loopback WordPress URL.' >&2; exit 1 ;;
esac
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT

cookies="$stage/cookies"
curl -fsS -c "$cookies" "$site/wp-login.php" > "$stage/login"
grep -q 'milmit.net' "$stage/login"
curl -fsS "$site/wp-login.php?action=aegivorn_2fa" > "$stage/login-2fa"
grep -q 'Aegivorn Security' "$stage/login-2fa"
printf '%s\n' 'PASS Core login shows security attribution and two-step 2FA endpoint renders'
curl -fsS -b "$cookies" -c "$cookies" -o "$stage/login-post" \
	--data-urlencode "log=$user" --data-urlencode "pwd=$password" \
	--data-urlencode "redirect_to=$site/wp-admin/" --data-urlencode "testcookie=1" "$site/wp-login.php"
grep -q 'wordpress_logged_in' "$cookies"
printf '%s\n' 'PASS Administrator can sign in with standard WordPress credentials'

for section in overview scans events incidents quarantine datasets diagnostics settings updates coverage firewall sites users reports admin-shield network migration antivirus components traffic; do
	curl -fsS -b "$cookies" "$site/wp-admin/admin.php?page=aegivorn-security&section=$section" > "$stage/$section"
	grep -q 'Aegivorn Security Center' "$stage/$section"
	grep -q 'aria-current="page"' "$stage/$section"
done
printf '%s\n' 'PASS All twenty Security Center views render for administrators'

status="$(curl -sS -o "$stage/rest" -w '%{http_code}' "$site/?rest_route=%2Faegivorn%2Fv1%2Fstatus")"
[[ "$status" == 401 ]]
printf '%s\n' 'PASS Unauthenticated HTTP status requests are denied'

status="$(curl -sS -b "$cookies" -o "$stage/action" -w '%{http_code}' \
	-d 'action=aegivorn_action&operation=save&mode=strict' "$site/wp-admin/admin-post.php")"
[[ "$status" == 403 ]]
printf '%s\n' 'PASS An authenticated request without a nonce cannot change settings'

nonce="$(python3 - "$stage/settings" <<'PY'
import re,sys
html=open(sys.argv[1]).read()
mark=html.index('name="operation" value="export_settings"')
match=re.search(r'name="_wpnonce" value="([^"]+)"',html[mark:])
print(match.group(1))
PY
)"
curl -fsS -b "$cookies" -D "$stage/export.headers" -o "$stage/export.json" \
	--data-urlencode 'action=aegivorn_action' --data-urlencode 'operation=export_settings' \
	--data-urlencode "_wpnonce=$nonce" "$site/wp-admin/admin-post.php"
grep -qi 'content-type: application/json' "$stage/export.headers"
python3 - "$stage/export.json" <<'PY'
import json,sys
with open(sys.argv[1]) as file:
    settings=json.load(file)
assert 'mode' in settings and 'retention' in settings
assert 'key' not in settings
PY
printf '%s\n' 'PASS A verified admin request exports the non-secret settings'

for report in export_report export_csv; do
	curl -fsS -b "$cookies" -D "$stage/$report.headers" -o "$stage/$report" \
		--data-urlencode 'action=aegivorn_action' --data-urlencode "operation=$report" \
		--data-urlencode "_wpnonce=$nonce" "$site/wp-admin/admin-post.php"
done
grep -qi 'content-type: application/json' "$stage/export_report.headers"
grep -qi 'content-type: text/csv' "$stage/export_csv.headers"
python3 - "$stage" <<'PY'
import csv,json,pathlib,sys
stage=pathlib.Path(sys.argv[1])
with (stage / 'export_report').open() as file:
    report=json.load(file)
assert report['period_days'] == 7 and report['coverage']
with (stage / 'export_csv').open(newline='') as file:
    rows=list(csv.reader(file))
assert rows[0] == ['utc','module','reason','severity','outcome']
assert len(rows) <= 501 and all(len(row) == len(rows[0]) for row in rows)
PY
printf '%s\n' 'PASS Authorized security report and bounded event CSV download'
