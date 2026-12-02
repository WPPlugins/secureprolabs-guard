<?php
/**
 * Lockouts Tab - Enhanced with Log Integration
 */

if (!defined('ABSPATH')) {
    exit;
}

$filter_ip = $this->request_text($_GET, 'ip'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
$filter_ip = filter_var($filter_ip, FILTER_VALIDATE_IP) ? $filter_ip : '';
$filter_status = $this->request_text($_GET, 'status', 'all'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
if (!in_array($filter_status, array('all', 'active', 'expired', 'permanent'), true)) {
    $filter_status = 'all';
}

// Get current lockouts with filters
global $wpdb;
$table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';

$now = time();
$lockouts = $wpdb->get_results($wpdb->prepare(
    "SELECT * FROM %i
    WHERE (%s = '' OR ip_address = %s)
      AND (%s <> 'active' OR ((permanent = 1 AND lockout_expiry = 0) OR lockout_expiry > %d))
      AND (%s <> 'expired' OR (NOT (permanent = 1 AND lockout_expiry = 0) AND lockout_expiry <= %d))
      AND (%s <> 'permanent' OR (permanent = 1 AND lockout_expiry = 0))
    ORDER BY created DESC LIMIT 100",
    $table_name, $filter_ip, $filter_ip,
    $filter_status, $now,
    $filter_status, $now,
    $filter_status
));

// Get logs for specific IP if filtered
$logs_table = $wpdb->prefix . 'secureprolabs_guard_logs';
$ip_logs = array();
if (!empty($filter_ip)) {
    $ip_logs = $wpdb->get_results($wpdb->prepare("SELECT * FROM %i WHERE ip_address = %s ORDER BY created DESC LIMIT 20", $logs_table,
        $filter_ip
    ));
}
?>

<div class="splg-lockouts">
    <h2><?php echo esc_html__('Lockout Management', 'secureprolabs-guard'); ?></h2>
    
    <!-- Filters -->
    <div class="tablenav top">
        <div class="alignleft actions">
            <form method="get" style="display: inline-block;">
                <input type="hidden" name="page" value="secureprolabs-guard">
                <input type="hidden" name="tab" value="lockouts">
                
                <label for="filter_ip"><?php echo esc_html__('Filter by IP:', 'secureprolabs-guard'); ?></label>
                <input type="text" id="filter_ip" name="ip" value="<?php echo esc_attr($filter_ip); ?>" 
                       placeholder="192.168.1.1" style="width: 150px;">
                
                <label for="filter_status"><?php echo esc_html__('Status:', 'secureprolabs-guard'); ?></label>
                <select id="filter_status" name="status">
                    <option value="all" <?php selected($filter_status, 'all'); ?>><?php echo esc_html__('All', 'secureprolabs-guard'); ?></option>
                    <option value="active" <?php selected($filter_status, 'active'); ?>><?php echo esc_html__('Active', 'secureprolabs-guard'); ?></option>
                    <option value="expired" <?php selected($filter_status, 'expired'); ?>><?php echo esc_html__('Expired', 'secureprolabs-guard'); ?></option>
                    <option value="permanent" <?php selected($filter_status, 'permanent'); ?>><?php echo esc_html__('Permanent', 'secureprolabs-guard'); ?></option>
                </select>
                
                <input type="submit" class="button" value="<?php echo esc_attr__('Filter', 'secureprolabs-guard'); ?>">
                
                <?php if (!empty($filter_ip) || $filter_status !== 'all'): ?>
                    <a href="?page=secureprolabs-guard&tab=lockouts" class="button">
                        <?php echo esc_html__('Clear Filters', 'secureprolabs-guard'); ?>
                    </a>
                <?php endif; ?>
            </form>
        </div>
        
    </div>
    
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 30px; margin-top: 20px;">
        <!-- Lockouts List -->
        <div>
            <h3><?php echo esc_html__('Current Lockouts', 'secureprolabs-guard'); ?></h3>
            
            <?php if (empty($lockouts)): ?>
                <p><?php echo esc_html__('No lockouts found.', 'secureprolabs-guard'); ?></p>
            <?php else: ?>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php echo esc_html__('IP Address', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Event Type', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Status', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Created', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Actions', 'secureprolabs-guard'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($lockouts as $lockout): ?>
                            <tr>
                                <td>
                                    <code><?php echo esc_html($lockout->ip_address); ?></code>
                                    <br>
                                    <a href="?page=secureprolabs-guard&tab=lockouts&ip=<?php echo esc_attr($lockout->ip_address); ?>" 
                                       class="button button-small">
                                        <?php echo esc_html__('View Logs', 'secureprolabs-guard'); ?>
                                    </a>
                                </td>
                                <td><?php echo esc_html(ucwords(str_replace('_', ' ', $lockout->event_type))); ?></td>
                                <td>
                                    <?php if (($lockout->permanent && (int) $lockout->lockout_expiry === 0)): ?>
                                        <span class="lockout-status permanent"><?php echo esc_html__('Permanent', 'secureprolabs-guard'); ?></span>
                                    <?php elseif ($lockout->lockout_expiry > time()): ?>
                                        <span class="lockout-status active"><?php echo esc_html__('Active', 'secureprolabs-guard'); ?></span>
                                        <br><small><?php
                                        /* translators: %s: Lockout expiry in the site's timezone. */
                                        echo esc_html(sprintf(__('Expires: %s', 'secureprolabs-guard'), get_date_from_gmt(gmdate('Y-m-d H:i:s', $lockout->lockout_expiry)))); ?></small>
                                    <?php else: ?>
                                        <span class="lockout-status expired"><?php echo esc_html__('Expired', 'secureprolabs-guard'); ?></span>
                                    <?php endif; ?>
                                </td>
                                <td><?php echo esc_html($lockout->created); ?></td>
                                <td>
                                    <?php if (($lockout->permanent && (int) $lockout->lockout_expiry === 0) || $lockout->lockout_expiry > time()): ?>
                                        <button type="button" class="button button-small unlock-btn" 
                                                data-ip="<?php echo esc_attr($lockout->ip_address); ?>" 
                                                data-event="<?php echo esc_attr($lockout->event_type); ?>">
                                            <?php echo esc_html__('Unlock', 'secureprolabs-guard'); ?>
                                        </button>
                                    <?php endif; ?>
                                    
                                    <button type="button" class="button button-small delete-btn" 
                                            data-id="<?php echo esc_attr($lockout->id); ?>">
                                        <?php echo esc_html__('Delete', 'secureprolabs-guard'); ?>
                                    </button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
        
        <!-- IP Logs (if filtered) -->
        <div>
            <?php if (!empty($filter_ip)): ?>
                <h3><?php
                /* translators: %s: IP address. */
                echo esc_html(sprintf(__('Recent Logs for %s', 'secureprolabs-guard'), $filter_ip)); ?></h3>
                
                <?php if (empty($ip_logs)): ?>
                    <p><?php echo esc_html__('No logs found for this IP.', 'secureprolabs-guard'); ?></p>
                <?php else: ?>
                    <div class="ip-logs">
                        <?php foreach ($ip_logs as $log): ?>
                            <div class="log-entry <?php echo esc_attr($log->event_action); ?>">
                                <div class="log-details">
                                    <strong><?php echo esc_html(ucwords(str_replace('_', ' ', $log->event_type))); ?></strong> - 
                                    <?php echo esc_html($log->event_action); ?>
                                </div>
                                <div class="log-meta">
                                    <?php echo esc_html($log->created); ?>
                                </div>
                                <?php if (!empty($log->details)): ?>
                                    <div class="log-description"><?php echo esc_html($log->details); ?></div>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            <?php else: ?>
                <h3><?php echo esc_html__('Quick Actions', 'secureprolabs-guard'); ?></h3>
                <div class="quick-actions">
                    <p><?php echo esc_html__('Select an IP address from the lockouts list to view detailed logs and take actions.', 'secureprolabs-guard'); ?></p>
                    
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<!-- Hidden forms for actions -->
<form id="unlock-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display: none;">
    <?php wp_nonce_field('secureprolabs_guard_unlock_ip'); ?>
    <input type="hidden" name="action" value="secureprolabs_guard_unlock_ip">
    <input type="hidden" name="ip" id="unlock-ip">
    <input type="hidden" name="event_type" id="unlock-event">
</form>

<form id="delete-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display: none;">
    <?php wp_nonce_field('secureprolabs_guard_delete_lockout'); ?>
    <input type="hidden" name="action" value="secureprolabs_guard_delete_lockout">
    <input type="hidden" name="lockout_id" id="delete-id">
</form>


