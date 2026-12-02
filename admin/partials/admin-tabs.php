<?php
/**
 * Tabbed Admin Interface for SecureProLabs Guard
 * Security hardened version
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// Verify user permissions
if (!current_user_can('manage_options')) {
    wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'secureprolabs-guard'), '', array('response' => 403));
}

// Get data for tabs with secure queries
global $wpdb;
$lockouts_table = $wpdb->prefix . 'secureprolabs_guard_lockouts';

$active_lockouts = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i
    WHERE lockout_expiry > %d OR (permanent = 1 AND lockout_expiry = 0)", $lockouts_table,
    time()
));

$active_tab = $this->request_text($_GET, 'tab'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$current_page_slug = $this->request_text($_GET, 'page'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
if (!in_array($active_tab, array('overview', 'settings', 'lockouts', 'logs', 'statistics'), true)) {
    $active_tab = array('secureprolabs-guard-lockouts' => 'lockouts', 'secureprolabs-guard-logs' => 'logs')[$current_page_slug] ?? 'overview';
}
$notice = $this->request_text($_GET, 'splg_notice'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$notices = array(
    'logs_cleared' => array('success', __('Security logs cleared.', 'secureprolabs-guard')),
    'logs_clear_failed' => array('error', __('Security logs could not be cleared.', 'secureprolabs-guard')),
    'logs_cleaned' => array('success', __('Log cleanup completed.', 'secureprolabs-guard')),
    'logs_cleanup_failed' => array('error', __('Log cleanup failed.', 'secureprolabs-guard')),
    'logs_cleanup_disabled' => array('info', __('Log retention is set to never delete.', 'secureprolabs-guard')),
    'settings_reset' => array('success', __('Settings reset to defaults.', 'secureprolabs-guard')),
    'settings_reset_failed' => array('error', __('Some settings could not be reset. Review the saved values.', 'secureprolabs-guard')),
    'manual_attempt_recorded' => array('info', __('Manual lockout request recorded. Check Lockouts for its status.', 'secureprolabs-guard')),
    'manual_attempt_failed' => array('error', __('The manual lockout request could not be recorded.', 'secureprolabs-guard')),
    'lockout_unlocked' => array('success', __('Lockout removed.', 'secureprolabs-guard')),
    'lockout_deleted' => array('success', __('Lockout record deleted.', 'secureprolabs-guard')),
    'lockout_change_failed' => array('error', __('No matching lockout changed. Refresh the list and try again.', 'secureprolabs-guard')),
);
?>

<div class="wrap">
    <h1><?php echo esc_html__('SecureProLabs Guard Dashboard', 'secureprolabs-guard'); ?></h1>

    <?php if (isset($notices[$notice])): ?>
        <div class="notice notice-<?php echo esc_attr($notices[$notice][0]); ?> is-dismissible">
            <p><?php echo esc_html($notices[$notice][1]); ?></p>
        </div>
    <?php endif; ?>
    <?php require SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/module-status.php'; ?>
    
    <!-- Tab Navigation -->
    <nav class="nav-tab-wrapper wp-clearfix">
        <a href="?page=secureprolabs-guard&tab=overview" class="nav-tab <?php echo esc_attr($active_tab === 'overview' ? 'nav-tab-active' : ''); ?>">
            <span class="dashicons dashicons-dashboard"></span> <?php echo esc_html__('Overview', 'secureprolabs-guard'); ?>
        </a>
        <a href="?page=secureprolabs-guard&tab=settings" class="nav-tab <?php echo esc_attr($active_tab === 'settings' ? 'nav-tab-active' : ''); ?>">
            <span class="dashicons dashicons-admin-settings"></span> <?php echo esc_html__('Settings', 'secureprolabs-guard'); ?>
        </a>
        <a href="?page=secureprolabs-guard&tab=lockouts" class="nav-tab <?php echo esc_attr($active_tab === 'lockouts' ? 'nav-tab-active' : ''); ?>">
            <span class="dashicons dashicons-lock"></span> <?php echo esc_html__('Lockouts', 'secureprolabs-guard'); ?>
            <?php if ($active_lockouts > 0): ?>
                <span class="update-plugins"><span class="plugin-count"><?php echo esc_html((string) $active_lockouts); ?></span></span>
            <?php endif; ?>
        </a>
        <a href="?page=secureprolabs-guard&tab=logs" class="nav-tab <?php echo esc_attr($active_tab === 'logs' ? 'nav-tab-active' : ''); ?>">
            <span class="dashicons dashicons-list-view"></span> <?php echo esc_html__('Security Logs', 'secureprolabs-guard'); ?>
        </a>
        <a href="?page=secureprolabs-guard&tab=statistics" class="nav-tab <?php echo esc_attr($active_tab === 'statistics' ? 'nav-tab-active' : ''); ?>">
            <span class="dashicons dashicons-chart-bar"></span> <?php echo esc_html__('Statistics', 'secureprolabs-guard'); ?>
        </a>
    </nav>

    <div class="tab-content">
        <?php
        switch ($active_tab) {
            case 'overview':
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-overview.php';
                break;
            case 'settings':
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-settings.php';
                break;
            case 'lockouts':
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-lockouts.php';
                break;
            case 'logs':
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-logs.php';
                break;
            case 'statistics':
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-statistics.php';
                break;
            default:
                include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/tab-overview.php';
        }
        ?>
    </div>
</div>


