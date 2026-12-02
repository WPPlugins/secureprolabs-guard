<?php
/**
 * Remove SecureProLabs Guard data on explicit WordPress uninstall.
 */

if (!defined('WP_UNINSTALL_PLUGIN') || WP_UNINSTALL_PLUGIN !== plugin_basename(__DIR__ . '/secureprolabs-guard.php')) {
    exit;
}

class SecureProLabs_Guard_Uninstaller {

    private const OPTIONS = array(
        'secureprolabs_guard_authorized_cron_ips',
        'secureprolabs_guard_block_suspicious_methods',
        'secureprolabs_guard_block_xmlrpc_completely',
        'secureprolabs_guard_cron_key',
        'secureprolabs_guard_cron_secret_key',
        'secureprolabs_guard_cron_security',
        'secureprolabs_guard_debug_mode',
        'secureprolabs_guard_elementor_honeypot',
        'secureprolabs_guard_form_rate_limit',
        'secureprolabs_guard_general_rate_limiting',
        'secureprolabs_guard_hide_lost_password_link',
        'secureprolabs_guard_hsts_subdomains',
        'secureprolabs_guard_ip_source',
        'secureprolabs_guard_lockout_times',
        'secureprolabs_guard_log_retention',
        'secureprolabs_guard_login_rate_limiting',
        'secureprolabs_guard_notify_admin',
        'secureprolabs_guard_notify_cron',
        'secureprolabs_guard_notify_email',
        'secureprolabs_guard_notify_lockouts',
        'secureprolabs_guard_notify_login_failures',
        'secureprolabs_guard_notify_xmlrpc',
        'secureprolabs_guard_password_reset_rate_limiting',
        'secureprolabs_guard_rate_limit_cf7',
        'secureprolabs_guard_rate_limit_elementor',
        'secureprolabs_guard_rate_limit_fluentforms',
        'secureprolabs_guard_remove_asset_versions',
        'secureprolabs_guard_rest_api_security',
        'secureprolabs_guard_security_headers',
        'secureprolabs_guard_server_hardening',
        'secureprolabs_guard_trusted_proxies',
        'secureprolabs_guard_xmlrpc_log_after',
        'secureprolabs_guard_xmlrpc_mail_after',
        'secureprolabs_guard_xmlrpc_security',
    );

    public static function run() {
        if (!is_multisite()) {
            self::remove_site_data();
            return;
        }

        // Older builds allowed activation on networks. Remove their site-local data.
        $batch_size = 100;
        for ($offset = 0; ; $offset += $batch_size) {
            $sites = get_sites(array(
                'fields' => 'ids',
                'number' => $batch_size,
                'offset' => $offset,
                'orderby' => 'id',
                'order' => 'ASC',
            ));
            foreach ($sites as $site_id) {
                switch_to_blog((int) $site_id);
                try {
                    self::remove_site_data();
                } finally {
                    restore_current_blog();
                }
            }
            if (count($sites) < $batch_size) {
                break;
            }
        }

        // Earlier uninstall code recognized these keys at network scope.
        foreach (get_networks(array('fields' => 'ids', 'number' => 0)) as $network_id) {
            foreach (self::OPTIONS as $option) {
                delete_network_option((int) $network_id, $option);
            }
        }
    }

    private static function remove_site_data() {
        global $wpdb;

        foreach (self::OPTIONS as $option) {
            delete_option($option);
        }

        // Remove persisted per-IP transient values and timeouts without flushing shared caches.
        foreach (array('secureprolabs_guard_xmlrpc_count_', 'secureprolabs_guard_xmlrpc_rate_', 'secureprolabs_guard_rl_', 'secureprolabs_guard_cron_mail_sent') as $prefix) {
            $names = $wpdb->get_col($wpdb->prepare(
                "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
                $wpdb->esc_like('_transient_' . $prefix) . '%',
                $wpdb->esc_like('_transient_timeout_' . $prefix) . '%'
            ));
            foreach ($names as $name) {
                $transient = preg_replace('/^_transient_(?:timeout_)?/', '', $name);
                delete_transient($transient);
                // The timeout can remain when its value is missing or stored in an external cache.
                delete_option($name);
            }
        }

        // Form limit counters are short lived transients (at most the configured window,
        // 24 hours at most). With a persistent object cache they are not stored in the
        // options table, cannot be listed here, and expire on their own.
        $logs_table = $wpdb->prefix . 'secureprolabs_guard_logs';
        $lockouts_table = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i, %i', $logs_table, $lockouts_table));

        wp_clear_scheduled_hook('secureprolabs_guard_cleanup_logs');
        wp_clear_scheduled_hook('secureprolabs_guard_lockout_expiry_check');
    }
}

SecureProLabs_Guard_Uninstaller::run();
