<?php
if (!defined('ABSPATH')) {
    exit;
}

$modules = array(
    'cron_security' => array(__('WP-Cron', 'secureprolabs-guard'), 'init', 'protect_wp_cron'),
    'xmlrpc_security' => array(__('XML-RPC', 'secureprolabs-guard'), 'xmlrpc_methods', 'disable_pingbacks'),
    'login_rate_limiting' => array(__('Login limits', 'secureprolabs-guard'), 'authenticate', 'check_login_attempt'),
    'rest_api_security' => array(__('REST API', 'secureprolabs-guard'), 'rest_endpoints', 'protect_users_endpoint'),
    'password_reset_rate_limiting' => array(__('Password reset', 'secureprolabs-guard'), 'allow_password_reset', 'check_password_reset_lockout'),
    'general_rate_limiting' => array(__('Forms and registration', 'secureprolabs-guard'), 'register_post', 'check_registration_rate_limit'),
    'server_hardening' => array(__('Server hardening', 'secureprolabs-guard'), 'wp_headers', 'modify_server_headers'),
);
?>

<section class="splg-module-status" aria-labelledby="splg-module-status-title">
    <h2 id="splg-module-status-title"><?php esc_html_e('Module status', 'secureprolabs-guard'); ?></h2>
    <p class="description"><?php esc_html_e('Enabled · loaded means WordPress registered the module’s main hook. Verify protection with a staging retest.', 'secureprolabs-guard'); ?></p>
    <ul class="splg-module-status-list" role="list">
        <?php foreach ($modules as $module => list($label, $hook, $callback)): ?>
            <?php
            $enabled = (bool) get_option('secureprolabs_guard_' . $module, true);
            $loaded = isset($this->$module) && false !== has_filter($hook, array($this->$module, $callback));
            $status = 'off';
            $message = __('Disabled', 'secureprolabs-guard');

            if ($enabled && !$loaded) {
                $status = 'attention';
                $message = __('Enabled · hook missing', 'secureprolabs-guard');
            } elseif ($enabled) {
                $status = 'loaded';
                $message = __('Enabled · loaded', 'secureprolabs-guard');
            }
            ?>
            <li class="splg-module-status-<?php echo esc_attr($status); ?>">
                <strong><?php echo esc_html($label); ?></strong>
                <span><?php echo esc_html($message); ?></span>
            </li>
        <?php endforeach; ?>
    </ul>
</section>
