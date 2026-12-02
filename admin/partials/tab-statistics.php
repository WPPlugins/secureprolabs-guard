<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Statistics Tab - Security Analytics
 */

global $wpdb;
$lockouts_table = $wpdb->prefix . 'secureprolabs_guard_lockouts';
$logs_table = $wpdb->prefix . 'secureprolabs_guard_logs';

// Get statistics for the last 30 days
$now = time();
$site_today = get_date_from_gmt(gmdate('Y-m-d H:i:s', $now), 'Y-m-d');
$thirty_days_ago = gmdate('Y-m-d', strtotime($site_today . ' UTC') - 30 * DAY_IN_SECONDS);
$yesterday = get_date_from_gmt(gmdate('Y-m-d H:i:s', $now - DAY_IN_SECONDS));

// Overall statistics
$total_lockouts = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i", $lockouts_table));
$active_lockouts = $wpdb->get_var($wpdb->prepare(
    "SELECT COUNT(*) FROM %i WHERE (permanent = 1 AND lockout_expiry = 0) OR lockout_expiry > %d",
    $lockouts_table,
    time()
));
$total_logs = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i", $logs_table));
$blocked_attempts = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE event_action = 'blocked'", $logs_table));

// Daily statistics for the last 30 days
$daily_stats = $wpdb->get_results($wpdb->prepare("
    SELECT DATE(created) as date, COUNT(*) as count 
    FROM %i 
    WHERE created >= %s 
    GROUP BY DATE(created) 
    ORDER BY date DESC
", $logs_table, $thirty_days_ago));

// Event type breakdown
$event_type_stats = $wpdb->get_results($wpdb->prepare("
    SELECT event_type, COUNT(*) as count 
    FROM %i 
    GROUP BY event_type 
    ORDER BY count DESC
", $logs_table));

// Event action breakdown
$event_action_stats = $wpdb->get_results($wpdb->prepare("
    SELECT event_action, COUNT(*) as count 
    FROM %i 
    GROUP BY event_action 
    ORDER BY count DESC
", $logs_table));

// Top blocked IPs
$top_blocked_ips = $wpdb->get_results($wpdb->prepare("
    SELECT ip_address, COUNT(*) as attempts 
    FROM %i 
    WHERE event_action = 'blocked' 
    GROUP BY ip_address 
    ORDER BY attempts DESC 
    LIMIT 10
", $logs_table));

// Lockout type breakdown
$lockout_type_stats = $wpdb->get_results($wpdb->prepare("
    SELECT event_type, COUNT(*) as count 
    FROM %i 
    GROUP BY event_type 
    ORDER BY count DESC
", $lockouts_table));

// Recent activity (last 24 hours)
$recent_activity = $wpdb->get_results($wpdb->prepare("
    SELECT event_type, event_action, COUNT(*) as count
    FROM %i
    WHERE created >= %s
    GROUP BY event_type, event_action
    ORDER BY count DESC
", $logs_table, $yesterday));
?>

<div class="splg-statistics">
    <h2><?php echo esc_html__('Security Statistics', 'secureprolabs-guard'); ?></h2>
    
    <!-- Overall Stats -->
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
            <div class="stat-number"><?php echo esc_html($blocked_attempts); ?></div>
            <div class="stat-label"><?php echo esc_html__('Blocked Attempts', 'secureprolabs-guard'); ?></div>
        </div>
    </div>
    
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 30px; margin-top: 30px;">
        <!-- Event Types Chart -->
        <div class="chart-container">
            <h3><?php echo esc_html__('Security Events by Type', 'secureprolabs-guard'); ?></h3>
            
            <?php if (!empty($event_type_stats)): ?>
                <div class="chart-data">
                    <?php foreach ($event_type_stats as $stat): ?>
                        <div class="chart-row">
                            <div class="chart-label"><?php echo esc_html(ucwords(str_replace('_', ' ', $stat->event_type))); ?></div>
                            <div class="chart-bar">
                                <div class="chart-fill" style="width: <?php echo esc_attr(($stat->count / $event_type_stats[0]->count) * 100); ?>%"></div>
                            </div>
                            <div class="chart-value"><?php echo esc_html($stat->count); ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php else: ?>
                <p><?php echo esc_html__('No event data available.', 'secureprolabs-guard'); ?></p>
            <?php endif; ?>
        </div>
        
        <!-- Event Actions Chart -->
        <div class="chart-container">
            <h3><?php echo esc_html__('Security Events by Action', 'secureprolabs-guard'); ?></h3>
            
            <?php if (!empty($event_action_stats)): ?>
                <div class="chart-data">
                    <?php foreach ($event_action_stats as $stat): ?>
                        <div class="chart-row">
                            <div class="chart-label"><?php echo esc_html(ucwords(str_replace('_', ' ', $stat->event_action))); ?></div>
                            <div class="chart-bar">
                                <div class="chart-fill" style="width: <?php echo esc_attr(($stat->count / $event_action_stats[0]->count) * 100); ?>%"></div>
                            </div>
                            <div class="chart-value"><?php echo esc_html($stat->count); ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php else: ?>
                <p><?php echo esc_html__('No action data available.', 'secureprolabs-guard'); ?></p>
            <?php endif; ?>
        </div>
    </div>
    
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 30px; margin-top: 30px;">
        <!-- Top Blocked IPs -->
        <div>
            <h3><?php echo esc_html__('Most Blocked IPs', 'secureprolabs-guard'); ?></h3>
            
            <?php if (!empty($top_blocked_ips)): ?>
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
            <?php else: ?>
                <p><?php echo esc_html__('No blocked IPs yet.', 'secureprolabs-guard'); ?></p>
            <?php endif; ?>
        </div>
        
        <!-- Lockout Types -->
        <div>
            <h3><?php echo esc_html__('Lockouts by Type', 'secureprolabs-guard'); ?></h3>
            
            <?php if (!empty($lockout_type_stats)): ?>
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php echo esc_html__('Event Type', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Count', 'secureprolabs-guard'); ?></th>
                            <th><?php echo esc_html__('Actions', 'secureprolabs-guard'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($lockout_type_stats as $stat): ?>
                            <tr>
                                <td><?php echo esc_html(ucwords(str_replace('_', ' ', $stat->event_type))); ?></td>
                                <td><?php echo esc_html($stat->count); ?></td>
                                <td>
                                    <a href="?page=secureprolabs-guard&tab=lockouts&status=all&type=<?php echo esc_attr($stat->event_type); ?>" 
                                       class="button button-small">
                                        <?php echo esc_html__('View Lockouts', 'secureprolabs-guard'); ?>
                                    </a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php else: ?>
                <p><?php echo esc_html__('No lockout data available.', 'secureprolabs-guard'); ?></p>
            <?php endif; ?>
        </div>
    </div>
    
    <!-- Recent Activity -->
    <div style="margin-top: 30px;">
        <h3><?php echo esc_html__('Recent Activity (Last 24 Hours)', 'secureprolabs-guard'); ?></h3>
        
        <?php if (!empty($recent_activity)): ?>
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php echo esc_html__('Event Type', 'secureprolabs-guard'); ?></th>
                        <th><?php echo esc_html__('Action', 'secureprolabs-guard'); ?></th>
                        <th><?php echo esc_html__('Count', 'secureprolabs-guard'); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($recent_activity as $activity): ?>
                        <tr>
                            <td><?php echo esc_html(ucwords(str_replace('_', ' ', $activity->event_type))); ?></td>
                            <td><?php echo esc_html(ucwords(str_replace('_', ' ', $activity->event_action))); ?></td>
                            <td><?php echo esc_html($activity->count); ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php else: ?>
            <p><?php echo esc_html__('No recent activity.', 'secureprolabs-guard'); ?></p>
        <?php endif; ?>
    </div>
    
    <!-- Daily Activity Chart -->
    <?php if (!empty($daily_stats)): ?>
        <div style="margin-top: 30px;">
            <h3><?php echo esc_html__('Daily Activity (Last 30 Days)', 'secureprolabs-guard'); ?></h3>
            
            <div class="daily-chart">
                <?php 
                $max_count = max(array_column($daily_stats, 'count'));
                foreach (array_reverse($daily_stats) as $day): 
                ?>
                    <div class="daily-bar" style="height: <?php echo esc_attr(($day->count / $max_count) * 100); ?>%">
                        <span class="daily-count"><?php echo esc_html($day->count); ?></span>
                        <span class="daily-date"><?php echo esc_html(wp_date('M j', strtotime($day->date . ' UTC'), new DateTimeZone('UTC'))); ?></span>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    <?php endif; ?>
</div>


