<?php
/**
 * One-click import of settings and history from an eligible previous installation.
 * Modified 2026-12-02: migration notice wording only; import behavior unchanged.
 */

if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Migration {

    const OLD_PLUGIN = 'securewp-pro/securewp-pro.php';
    const OLD_PREFIX = 'securewp_pro_';
    const NEW_PREFIX = 'secureprolabs_guard_';
    const DISMISS_OPTION = 'secureprolabs_guard_migration_done';
    const ACTION = 'secureprolabs_guard_import_old';

    /**
     * Option names, without prefix, that are copied from the old plugin.
     */
    private static $options = array(
        'cron_security', 'cron_secret_key', 'xmlrpc_security', 'block_xmlrpc_completely',
        'block_suspicious_methods', 'login_rate_limiting', 'rest_api_security',
        'password_reset_rate_limiting', 'hide_lost_password_link', 'general_rate_limiting',
        'rate_limit_cf7', 'rate_limit_fluentforms', 'rate_limit_elementor', 'elementor_honeypot',
        'server_hardening', 'security_headers', 'remove_asset_versions', 'hsts_subdomains',
        'lockout_times', 'form_rate_limit', 'notify_admin', 'notify_email', 'notify_login_failures',
        'notify_lockouts', 'notify_xmlrpc', 'notify_cron', 'authorized_cron_ips', 'log_retention',
        'debug_mode', 'ip_source', 'trusted_proxies',
    );

    public function __construct() {
        add_action('admin_notices', array($this, 'maybe_show_notice'));
        add_action('admin_post_' . self::ACTION, array($this, 'handle_import'));
    }

    private function old_data_exists() {
        global $wpdb;
        if (get_option(self::DISMISS_OPTION)) {
            return false;
        }
        if (get_option(self::OLD_PREFIX . 'login_rate_limiting', null) !== null
            || get_option(self::OLD_PREFIX . 'cron_secret_key', null) !== null) {
            return true;
        }
        $table = $wpdb->prefix . self::OLD_PREFIX . 'logs';
        return $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
    }

    public function maybe_show_notice() {
        if (!current_user_can('manage_options') || !$this->old_data_exists()) {
            return;
        }
        $done = isset($_GET['splg_imported']) ? sanitize_key(wp_unslash($_GET['splg_imported'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ($done === '1') {
            return;
        }
        ?>
        <div class="notice notice-info">
            <p><strong><?php esc_html_e('Previous installation settings found.', 'secureprolabs-guard'); ?></strong>
            <?php esc_html_e('Import your settings, lockouts and logs into SecureProLabs Guard. The previous plugin will then be deactivated so the two plugins do not run together.', 'secureprolabs-guard'); ?></p>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <?php wp_nonce_field(self::ACTION); ?>
                <input type="hidden" name="action" value="<?php echo esc_attr(self::ACTION); ?>">
                <p><button type="submit" class="button button-primary"><?php esc_html_e('Import and deactivate previous plugin', 'secureprolabs-guard'); ?></button></p>
            </form>
        </div>
        <?php
    }

    public function handle_import() {
        $nonce = isset($_POST['_wpnonce']) && is_string($_POST['_wpnonce']) ? sanitize_text_field(wp_unslash($_POST['_wpnonce'])) : '';
        if (!current_user_can('manage_options') || !wp_verify_nonce($nonce, self::ACTION)) {
            wp_die(esc_html__('Unauthorized request', 'secureprolabs-guard'), '', array('response' => 403));
        }

        foreach (self::$options as $name) {
            $value = get_option(self::OLD_PREFIX . $name, null);
            if ($value !== null) {
                update_option(self::NEW_PREFIX . $name, $value);
            }
        }
        $this->copy_table('lockouts');
        $this->copy_table('logs');

        if (!function_exists('deactivate_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (is_plugin_active(self::OLD_PLUGIN)) {
            deactivate_plugins(self::OLD_PLUGIN);
        }
        update_option(self::DISMISS_OPTION, 1, false);

        wp_safe_redirect(add_query_arg('splg_imported', '1', admin_url('plugins.php')));
        exit;
    }

    /**
     * Copy rows from the old table into the matching new table when both exist and share columns.
     */
    private function copy_table($suffix) {
        global $wpdb;
        $old = $wpdb->prefix . self::OLD_PREFIX . $suffix;
        $new = $wpdb->prefix . self::NEW_PREFIX . $suffix;
        foreach (array($old, $new) as $table) {
            if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) !== $table) {
                return false;
            }
        }
        $old_cols = $wpdb->get_results($wpdb->prepare('SHOW COLUMNS FROM %i', $old), ARRAY_A);
        $new_cols = $wpdb->get_results($wpdb->prepare('SHOW COLUMNS FROM %i', $new), ARRAY_A);
        $new_names = array();
        foreach ((array) $new_cols as $col) {
            // Auto-increment keys are left to the new table, so old rows never collide with rows Guard already wrote.
            if (stripos((string) $col['Extra'], 'auto_increment') === false) {
                $new_names[] = $col['Field'];
            }
        }
        $shared = array_flip(array_intersect(wp_list_pluck((array) $old_cols, 'Field'), $new_names));
        if (!$shared) {
            return false;
        }

        $batch = 500;
        $offset = 0;
        do {
            $rows = $wpdb->get_results($wpdb->prepare('SELECT * FROM %i LIMIT %d OFFSET %d', $old, $batch, $offset), ARRAY_A);
            foreach ((array) $rows as $row) {
                if ($wpdb->insert($new, array_intersect_key($row, $shared)) === false) {
                    return false;
                }
            }
            $offset += $batch;
        } while (is_array($rows) && count($rows) === $batch);

        return true;
    }
}
