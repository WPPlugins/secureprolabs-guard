<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Overview Tab - Dashboard Summary
 */

// Get statistics
global $wpdb;
$lockouts_table = $wpdb->prefix . 'secureprolabs_guard_lockouts';
$logs_table = $wpdb->prefix . 'secureprolabs_guard_logs';

$total_lockouts = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i", $lockouts_table));
$active_lockouts = $wpdb->get_var($wpdb->prepare(
    "SELECT COUNT(*) FROM %i WHERE (permanent = 1 AND lockout_expiry = 0) OR lockout_expiry > %d",
    $lockouts_table,
    time()
));
$total_logs = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i", $logs_table));
$today_logs = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE DATE(created) = %s", $logs_table,
    current_time('Y-m-d')
));

$recent_events = $wpdb->get_results($wpdb->prepare("
    SELECT * FROM %i 
    ORDER BY created DESC 
    LIMIT 10
", $logs_table));

$top_blocked_ips = $wpdb->get_results($wpdb->prepare("
    SELECT ip_address, COUNT(*) as attempts 
    FROM %i 
    WHERE event_action = 'blocked' 
    GROUP BY ip_address 
    ORDER BY attempts DESC 
    LIMIT 5
", $logs_table));
?>

<div class="splg-overview">
    <h2><?php echo esc_html__('Security Dashboard', 'secureprolabs-guard'); ?></h2>

    <?php $ip_diag = secureprolabs_guard_ip_diagnostics(); ?>
    <?php if ($ip_diag['needs_attention']): ?>
        <div class="notice notice-warning inline">
            <p>
                <strong><?php echo esc_html__('Check client IP detection.', 'secureprolabs-guard'); ?></strong>
                <?php echo esc_html__('Your site appears to be behind a proxy or CDN such as Cloudflare, and SecureProLabs Guard is seeing the proxy\'s address instead of the visitor\'s. Lockouts could block every visitor using that proxy.', 'secureprolabs-guard'); ?>
                <a href="<?php echo esc_url(admin_url('admin.php?page=secureprolabs-guard&tab=settings&subtab=advanced#client-ip')); ?>"><?php echo esc_html__('Review IP settings', 'secureprolabs-guard'); ?></a>
            </p>
        </div>
    <?php endif; ?>
    
    <!-- Quick Stats -->
    <div class="quick-stats">
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($total_lockouts); ?></div>
            <div class="stat-label"><?php echo esc_html__('Total Lockouts', 'secureprolabs-guard'); ?></div>
        </div>
        
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($active_lockouts); ?></div>
            <div class="stat-label"><?php echo esc_html__('Active Lockouts', 'secureprolabs-guard'); ?></div>
        </div>
        
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($total_logs); ?></div>
            <div class="stat-label"><?php echo esc_html__('Total Log Entries', 'secureprolabs-guard'); ?></div>
        </div>
        
        <div class="stat-card">
            <div class="stat-number"><?php echo esc_html($today_logs); ?></div>
            <div class="stat-label"><?php echo esc_html__('Today\'s Events', 'secureprolabs-guard'); ?></div>
        </div>
    </div>
    
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 30px; margin-top: 30px;">
        <!-- Recent Security Events -->
        <div>
            <h3><?php echo esc_html__('Recent Security Events', 'secureprolabs-guard'); ?></h3>
            
            <?php if (empty($recent_events)): ?>
                <p><?php echo esc_html__('No security events recorded yet.', 'secureprolabs-guard'); ?></p>
            <?php else: ?>
                <div class="recent-events">
                    <?php foreach ($recent_events as $event): ?>
                        <div class="log-entry <?php echo esc_attr($event->event_action); ?>">
                            <div class="log-details">
                                <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $event->event_type))); ?></strong> - 
                                <?php echo esc_html($event->event_action); ?>
                            </div>
                            <div class="log-meta">
                                <span class="ip-address"><?php echo esc_html($event->ip_address); ?></span> • 
                                <?php echo esc_html($event->created); ?>
                            </div>
                            <?php if (!empty($event->details)): ?>
                                <div class="log-description"><?php echo esc_html($event->details); ?></div>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>
                
                <p>
                    <a href="?page=secureprolabs-guard&tab=logs" class="button">
                        <?php echo esc_html__('View All Logs', 'secureprolabs-guard'); ?>
                    </a>
                </p>
            <?php endif; ?>
        </div>
        
        <!-- Top Blocked IPs -->
        <div>
            <h3><?php echo esc_html__('Most Blocked IPs', 'secureprolabs-guard'); ?></h3>
            
            <?php if (empty($top_blocked_ips)): ?>
                <p><?php echo esc_html__('No blocked IPs yet.', 'secureprolabs-guard'); ?></p>
            <?php else: ?>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php echo esc_html__('IP Address', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Block Attempts', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Actions', 'secureprolabs-guard'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($top_blocked_ips as $ip_data): ?>
                            <tr>
                                <td><code><?php echo esc_html($ip_data->ip_address); ?></code></td>
                                <td><?php echo esc_html($ip_data->attempts); ?></td>
                                <td>
                                    <a href="?page=secureprolabs-guard&tab=lockouts&ip=<?php echo esc_attr($ip_data->ip_address); ?>" 
                                       class="button button-small">
                                        <?php echo esc_html__('View Details', 'secureprolabs-guard'); ?>
                                    </a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
                
                <p>
                    <a href="?page=secureprolabs-guard&tab=lockouts" class="button">
                        <?php echo esc_html__('Manage All Lockouts', 'secureprolabs-guard'); ?>
                    </a>
                </p>
            <?php endif; ?>
        </div>
    </div>
    
    <!-- Quick Actions -->
    <div style="margin-top: 30px; padding: 20px; background: #f8f9fa; border-radius: 4px;">
        <h3><?php echo esc_html__('Quick Actions', 'secureprolabs-guard'); ?></h3>
        <div class="action-buttons">
            <a href="?page=secureprolabs-guard&tab=settings" class="button button-primary">
                <span class="dashicons dashicons-admin-settings"></span> <?php echo esc_html__('Configure Settings', 'secureprolabs-guard'); ?>
            </a>
            
            <a href="?page=secureprolabs-guard&tab=lockouts" class="button">
                <span class="dashicons dashicons-lock"></span> <?php echo esc_html__('Manage Lockouts', 'secureprolabs-guard'); ?>
            </a>
            
            <a href="?page=secureprolabs-guard&tab=logs" class="button">
                <span class="dashicons dashicons-list-view"></span> <?php echo esc_html__('View Security Logs', 'secureprolabs-guard'); ?>
            </a>
            
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js(__('Are you sure you want to clear all security logs? This action cannot be undone.', 'secureprolabs-guard')); ?>');">
                <?php wp_nonce_field('secureprolabs_guard_clear_logs'); ?>
                <input type="hidden" name="action" value="secureprolabs_guard_clear_logs">
                <input type="hidden" name="return_tab" value="overview">
                <button type="submit" class="button">
                    <span class="dashicons dashicons-trash"></span> <?php echo esc_html__('Clear All Logs', 'secureprolabs-guard'); ?>
                </button>
            </form>
        </div>
    </div>
</div>

