#!/usr/bin/env bash
set -euo pipefail

site="${AEGIVORN_TEST_WP_PATH:?Provide the disposable WordPress directory}"
archive="${AEGIVORN_TEST_ARCHIVE:?Provide the installable Aegivorn ZIP}"
runner="${AEGIVORN_TEST_WP_CLI:-wp}"
options=(--path="$site")
if [[ "$(id -u)" == 0 ]]; then
	options+=(--allow-root)
fi
wptest() {
	if [[ "$runner" == *.phar ]]; then
		php "$runner" "${options[@]}" "$@"
	else
		"$runner" "${options[@]}" "$@"
	fi
}
wptest eval 'if (!defined("AEGIVORN_TEST_ENVIRONMENT") || AEGIVORN_TEST_ENVIRONMENT !== true || is_multisite()) { exit(1); }'
wptest aegivorn scan start files
wptest user meta update qaadmin _aegivorn_workspace '{"layout":"native","theme":"dark"}' --format=json
wptest plugin deactivate aegivorn-security
wptest eval '
	global $wpdb;
	$table = $wpdb->prefix . "aegivorn_scan_jobs";
	$status = $wpdb->get_var($wpdb->prepare("SELECT status FROM %i ORDER BY id DESC LIMIT 1", $table));
	if ($status !== "paused" || wp_next_scheduled("aegivorn_scan_tick")) { exit(1); }
	echo "PASS deactivation pauses queued scan and unschedules cron\n";
'
wptest plugin uninstall aegivorn-security
wptest eval 'if (!(int)get_option("aegivorn_schema") || !get_user_meta(get_user_by("login","qaadmin")->ID,"_aegivorn_workspace",true)) { exit(1); } echo "PASS default uninstall retains data and appearance\n";'
wptest plugin install "$archive" --activate
wptest eval '
	$settings = Aegivorn\Security\Core\Settings::get();
	$settings["delete_data"] = true;
	if (!Aegivorn\Security\Core\Settings::save($settings)) { exit(1); }
'
wptest plugin uninstall aegivorn-security --deactivate
wptest eval '
	global $wpdb;
	$table = $wpdb->prefix . "aegivorn_events";
	$admin = get_user_by("login","qaadmin");
	if (get_option("aegivorn_schema") || $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $wpdb->esc_like($table))) || !$admin || get_user_meta($admin->ID,"_aegivorn_workspace",true)) { exit(1); }
	echo "PASS explicit uninstall removes plugin data and preserves WordPress account\n";
'
wptest plugin install "$archive" --activate
