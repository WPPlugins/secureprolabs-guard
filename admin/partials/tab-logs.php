<?php
/**
 * Logs Tab - Enhanced Security Logs with Actions
 */

if (!defined('ABSPATH')) {
    exit;
}

$filter_type = $this->request_text($_GET, 'type', 'all'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$filter_action = $this->request_text($_GET, 'action', 'all'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$filter_type = strlen($filter_type) <= 50 ? $filter_type : 'all';
$filter_action = strlen($filter_action) <= 50 ? $filter_action : 'all';
$filter_ip = $this->request_text($_GET, 'ip'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$filter_ip = filter_var($filter_ip, FILTER_VALIDATE_IP) ? $filter_ip : '';
$filter_date = $this->request_text($_GET, 'date'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$filter_date = $this->valid_date($filter_date) ? $filter_date : '';

// Get recent logs with filters
global $wpdb;
$logs_table = $wpdb->prefix . 'secureprolabs_guard_logs';

$logs = $wpdb->get_results($wpdb->prepare(
    "SELECT * FROM %i
    WHERE (%d = 0 OR event_type = %s)
      AND (%d = 0 OR event_action = %s)
      AND (%d = 0 OR ip_address = %s)
      AND (%d = 0 OR DATE(created) = %s)
    ORDER BY created DESC LIMIT 200",
    $logs_table,
    $filter_type !== 'all' ? 1 : 0, $filter_type,
    $filter_action !== 'all' ? 1 : 0, $filter_action,
    $filter_ip !== '' ? 1 : 0, $filter_ip,
    $filter_date !== '' ? 1 : 0, $filter_date !== '' ? $filter_date : '1970-01-01'
));

// Get log statistics
$total_logs = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i", $logs_table));
$today_logs = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE DATE(created) = %s", $logs_table,
    current_time('Y-m-d')
));

$event_types = $wpdb->get_results($wpdb->prepare("SELECT event_type, COUNT(*) as count FROM %i GROUP BY event_type ORDER BY count DESC", $logs_table));
$event_actions = $wpdb->get_results($wpdb->prepare("SELECT event_action, COUNT(*) as count FROM %i GROUP BY event_action ORDER BY count DESC", $logs_table));
?>

<div class="splg-logs">
    <h2><?php echo esc_html__('Security Logs', 'secureprolabs-guard'); ?></h2>
    
    <!-- Statistics -->
    <div class="quick-stats" style="margin-bottom: 20px;">
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($total_logs); ?></div>
            <div class="stat-label"><?php echo esc_html__('Total Logs', 'secureprolabs-guard'); ?></div>
        </div>
        
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($today_logs); ?></div>
            <div class="stat-label"><?php echo esc_html__('Today\'s Events', 'secureprolabs-guard'); ?></div>
        </div>
        
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html(count($logs)); ?></div>
            <div class="stat-label"><?php echo esc_html__('Filtered Results', 'secureprolabs-guard'); ?></div>
        </div>
    </div>
    
    <!-- Filters -->
    <div class="tablenav top">
        <div class="alignleft actions">
            <form method="get" style="display: inline-block;">
                <input type="hidden" name="page" value="secureprolabs-guard">
                <input type="hidden" name="tab" value="logs">
                
                <label for="filter_type"><?php echo esc_html__('Event Type:', 'secureprolabs-guard'); ?></label>
                <select id="filter_type" name="type">
                    <option value="all" <?php selected($filter_type, 'all'); ?>><?php echo esc_html__('All Types', 'secureprolabs-guard'); ?></option>
                    <?php foreach ($event_types as $type): ?>
                        <option value="<?php echo esc_attr($type->event_type); ?>" <?php selected($filter_type, $type->event_type); ?>>
                            <?php echo esc_html(ucwords(str_replace('_', ' ', $type->event_type))); ?> (<?php echo esc_html($type->count); ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
                
                <label for="filter_action"><?php echo esc_html__('Action:', 'secureprolabs-guard'); ?></label>
                <select id="filter_action" name="action">
                    <option value="all" <?php selected($filter_action, 'all'); ?>><?php echo esc_html__('All Actions', 'secureprolabs-guard'); ?></option>
                    <?php foreach ($event_actions as $action): ?>
                        <option value="<?php echo esc_attr($action->event_action); ?>" <?php selected($filter_action, $action->event_action); ?>>
                            <?php echo esc_html(ucwords(str_replace('_', ' ', $action->event_action))); ?> (<?php echo esc_html($action->count); ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
                
                <label for="filter_ip"><?php echo esc_html__('IP Address:', 'secureprolabs-guard'); ?></label>
                <input type="text" id="filter_ip" name="ip" value="<?php echo esc_attr($filter_ip); ?>" 
                       placeholder="192.168.1.1" style="width: 150px;">
                
                <label for="filter_date"><?php echo esc_html__('Date:', 'secureprolabs-guard'); ?></label>
                <input type="date" id="filter_date" name="date" value="<?php echo esc_attr($filter_date); ?>">
                
                <input type="submit" class="button" value="<?php echo esc_attr__('Filter', 'secureprolabs-guard'); ?>">
                
                <?php if ($filter_type !== 'all' || $filter_action !== 'all' || !empty($filter_ip) || !empty($filter_date)): ?>
                    <a href="?page=secureprolabs-guard&tab=logs" class="button">
                        <?php echo esc_html__('Clear Filters', 'secureprolabs-guard'); ?>
                    </a>
                <?php endif; ?>
            </form>
        </div>
        
        <div class="alignright actions">
            <button type="submit" class="button" form="export-logs-form">
                <?php echo esc_html__('Export Logs', 'secureprolabs-guard'); ?>
            </button>
            
            <button type="submit" class="button" form="clear-logs-form">
                <?php echo esc_html__('Clear All Logs', 'secureprolabs-guard'); ?>
            </button>
        </div>
    </div>
    
    <!-- Logs Display -->
    <?php if (empty($logs)): ?>
        <div class="notice notice-info">
            <p><?php echo esc_html__('No security logs found.', 'secureprolabs-guard'); ?></p>
        </div>
    <?php else: ?>
        <div class="logs-container">
            <?php foreach ($logs as $log): ?>
                <div class="log-entry <?php echo esc_attr($log->event_action); ?>">
                    <div class="log-header">
                        <div class="log-type">
                            <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $log->event_type))); ?></strong> - 
                            <?php echo esc_html(ucwords(str_replace('_', ' ', $log->event_action))); ?>
                        </div>
                        
                        <div class="log-actions">
                            <span class="ip-address"><?php echo esc_html($log->ip_address); ?></span>
                            
                            <?php if ($log->event_action === 'failed_attempt' || $log->event_action === 'blocked'): ?>
                                <button type="button" class="button button-small lockout-ip-btn" 
                                        data-ip="<?php echo esc_attr($log->ip_address); ?>">
                                    <?php echo esc_html__('Lockout IP', 'secureprolabs-guard'); ?>
                                </button>
                            <?php endif; ?>
                            
                            <a href="?page=secureprolabs-guard&tab=lockouts&ip=<?php echo esc_attr($log->ip_address); ?>" 
                               class="button button-small">
                                <?php echo esc_html__('View IP Details', 'secureprolabs-guard'); ?>
                            </a>
                        </div>
                    </div>
                    
                    <div class="log-meta">
                        <span class="log-time"><?php echo esc_html($log->created); ?></span>
                    </div>
                    
                    <?php if (!empty($log->details)): ?>
                        <div class="log-description"><?php echo esc_html($log->details); ?></div>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
        
        <?php if (count($logs) >= 200): ?>
            <div class="notice notice-info">
                <p><?php echo esc_html__('Showing the 200 most recent logs. Use filters to narrow down results.', 'secureprolabs-guard'); ?></p>
            </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<!-- Hidden forms for actions -->
<form id="lockout-ip-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display: none;">
    <?php wp_nonce_field('secureprolabs_guard_lockout_ip'); ?>
    <input type="hidden" name="action" value="secureprolabs_guard_lockout_ip">
    <input type="hidden" name="ip" id="lockout-ip-address">
</form>

<form id="clear-logs-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js(__('Are you sure you want to clear all security logs? This action cannot be undone.', 'secureprolabs-guard')); ?>');" style="display: none;">
    <?php wp_nonce_field('secureprolabs_guard_clear_logs'); ?>
    <input type="hidden" name="action" value="secureprolabs_guard_clear_logs">
</form>

<form id="export-logs-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display: none;">
    <?php wp_nonce_field('secureprolabs_guard_export_logs'); ?>
    <input type="hidden" name="action" value="secureprolabs_guard_export_logs">
</form>


