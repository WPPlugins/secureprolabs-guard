<?php
/**
 * Settings Tab - Configuration Options with Vertical Sub-tabs
 */

if (!defined('ABSPATH')) {
    exit;
}

$settings_subtab = $this->request_text($_GET, 'subtab', 'security-features'); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only admin view filter, sanitized and allowlisted; changes no data.
if (!in_array($settings_subtab, array('security-features', 'lockout', 'notifications', 'advanced'), true)) {
    $settings_subtab = 'security-features';
}
?>

<div class="splg-settings">
    <h2><?php echo esc_html__('Security Settings', 'secureprolabs-guard'); ?></h2>
    
    <!-- Unsaved Changes Notice -->
    <div id="splg-unsaved-notice" class="notice notice-warning is-dismissible" style="display: none;">
        <p>
            <strong><?php echo esc_html__('You have unsaved changes!', 'secureprolabs-guard'); ?></strong>
            <?php echo esc_html__('Please save your settings before navigating away from this page.', 'secureprolabs-guard'); ?>
        </p>
    </div>
    
    <!-- Uninstall Warning Notice -->
    <div class="notice notice-warning">
        <p><strong><?php echo esc_html__('Important:', 'secureprolabs-guard'); ?></strong> 
        <?php echo esc_html__('If you uninstall this plugin, all security logs and lockout data will be permanently deleted. Make sure to backup any important security data before uninstalling.', 'secureprolabs-guard'); ?>
        </p>
    </div>
    
    <!-- Vertical Sub-tabs Navigation -->
    <div class="settings-tabs-wrapper">
        <div class="settings-nav-tabs">
            <a href="?page=secureprolabs-guard&tab=settings&subtab=security-features" 
               class="settings-nav-tab <?php echo esc_attr($settings_subtab === 'security-features' ? 'active' : ''); ?>">
                <span class="dashicons dashicons-shield"></span>
                <span class="tab-label"><?php echo esc_html__('Security Features', 'secureprolabs-guard'); ?></span>
                <span class="tab-desc"><?php echo esc_html__('Core security protections', 'secureprolabs-guard'); ?></span>
            </a>
            
            <a href="?page=secureprolabs-guard&tab=settings&subtab=lockout" 
               class="settings-nav-tab <?php echo esc_attr($settings_subtab === 'lockout' ? 'active' : ''); ?>">
                <span class="dashicons dashicons-lock"></span>
                <span class="tab-label"><?php echo esc_html__('Lockout Settings', 'secureprolabs-guard'); ?></span>
                <span class="tab-desc"><?php echo esc_html__('IP lockout configuration', 'secureprolabs-guard'); ?></span>
            </a>
            
            <a href="?page=secureprolabs-guard&tab=settings&subtab=notifications" 
               class="settings-nav-tab <?php echo esc_attr($settings_subtab === 'notifications' ? 'active' : ''); ?>">
                <span class="dashicons dashicons-email-alt"></span>
                <span class="tab-label"><?php echo esc_html__('Notifications', 'secureprolabs-guard'); ?></span>
                <span class="tab-desc"><?php echo esc_html__('Email alerts & reports', 'secureprolabs-guard'); ?></span>
            </a>
            
            <a href="?page=secureprolabs-guard&tab=settings&subtab=advanced" 
               class="settings-nav-tab <?php echo esc_attr($settings_subtab === 'advanced' ? 'active' : ''); ?>">
                <span class="dashicons dashicons-admin-tools"></span>
                <span class="tab-label"><?php echo esc_html__('Advanced', 'secureprolabs-guard'); ?></span>
                <span class="tab-desc"><?php echo esc_html__('Advanced configuration', 'secureprolabs-guard'); ?></span>
            </a>
        </div>
        
        <div class="settings-content">
            <?php if ($settings_subtab === 'security-features'): ?>
                <form method="post" action="options.php">
                    <?php
                    settings_fields('secureprolabs_guard_security_settings');
                    do_settings_sections('secureprolabs_guard_security_settings');
                    ?>
                    
                    <!-- Top Save Button Area -->
                    <div class="splg-top-save-area">
                        <div class="splg-save-wrapper">
                            <?php submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false); ?>
                            <button type="button" class="button splg-cancel-button" style="display: none;">
                                <?php echo esc_html__('Cancel Changes', 'secureprolabs-guard'); ?>
                            </button>
                            <span class="splg-save-description"><?php echo esc_html__('Save your security feature settings', 'secureprolabs-guard'); ?></span>
                        </div>
                    </div>
            <?php elseif ($settings_subtab === 'lockout'): ?>
                <form method="post" action="options.php">
                    <?php
                    settings_fields('secureprolabs_guard_lockout_settings');
                    do_settings_sections('secureprolabs_guard_lockout_settings');
                    ?>
                    
                    <!-- Top Save Button Area -->
                    <div class="splg-top-save-area">
                        <div class="splg-save-wrapper">
                            <?php submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false); ?>
                            <button type="button" class="button splg-cancel-button" style="display: none;">
                                <?php echo esc_html__('Cancel Changes', 'secureprolabs-guard'); ?>
                            </button>
                            <span class="splg-save-description"><?php echo esc_html__('Save your lockout configuration', 'secureprolabs-guard'); ?></span>
                        </div>
                    </div>
            <?php elseif ($settings_subtab === 'notifications'): ?>
                <form method="post" action="options.php">
                    <?php
                    settings_fields('secureprolabs_guard_notification_settings');
                    do_settings_sections('secureprolabs_guard_notification_settings');
                    ?>
                    
                    <!-- Top Save Button Area -->
                    <div class="splg-top-save-area">
                        <div class="splg-save-wrapper">
                            <?php submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false); ?>
                            <button type="button" class="button splg-cancel-button" style="display: none;">
                                <?php echo esc_html__('Cancel Changes', 'secureprolabs-guard'); ?>
                            </button>
                            <span class="splg-save-description"><?php echo esc_html__('Save your notification preferences', 'secureprolabs-guard'); ?></span>
                        </div>
                    </div>
            <?php elseif ($settings_subtab === 'advanced'): ?>
                <form method="post" action="options.php">
                    <?php
                    settings_fields('secureprolabs_guard_advanced_settings');
                    do_settings_sections('secureprolabs_guard_advanced_settings');
                    ?>
                    
                    <!-- Top Save Button Area -->
                    <div class="splg-top-save-area">
                        <div class="splg-save-wrapper">
                            <?php submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false); ?>
                            <button type="button" class="button splg-cancel-button" style="display: none;">
                                <?php echo esc_html__('Cancel Changes', 'secureprolabs-guard'); ?>
                            </button>
                            <span class="splg-save-description"><?php echo esc_html__('Save your advanced configuration', 'secureprolabs-guard'); ?></span>
                        </div>
                    </div>
            <?php endif; ?>
                
                <?php if ($settings_subtab === 'security-features'): ?>
                    <!-- Security Features Sub-tab with Horizontal Tabs -->
                    <div class="settings-section">
                        <!-- Horizontal Tabs Navigation -->
                        <div class="splg-horizontal-tabs">
                            <button type="button" class="splg-tab-button active" data-tab="core-security">
                                <?php echo esc_html__('Core Security Features', 'secureprolabs-guard'); ?>
                            </button>
                            <button type="button" class="splg-tab-button" data-tab="server-hardening">
                                <?php echo esc_html__('Server Hardening Features', 'secureprolabs-guard'); ?>
                            </button>
                            <button type="button" class="splg-tab-button" data-tab="rate-limiting">
                                <?php echo esc_html__('Rate Limiting Features', 'secureprolabs-guard'); ?>
                            </button>
                        </div>
                        
                        <!-- Tab Content Containers -->
                        <div class="splg-tab-content">
                            <!-- Core Security Features Tab -->
                            <div class="splg-tab-pane active" id="core-security">
                                <h3><?php echo esc_html__('Core Security Features', 'secureprolabs-guard'); ?></h3>
                                <p class="description"><?php echo esc_html__('Configure the main security protections for your WordPress site.', 'secureprolabs-guard'); ?></p>
                                
                                <table class="form-table">
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('WP-Cron Security', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_cron_security" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_cron_security', true)); ?> />
                                                <?php echo esc_html__('Protect WP-Cron from DoS attacks', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Adds authentication to WP-Cron requests to prevent unauthorized access.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_cron_security"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('REST API Security', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_rest_api_security" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_rest_api_security', true)); ?> />
                                                <?php echo esc_html__('Protect REST API user endpoints', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Prevents disclosure of usernames through REST API endpoints.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_rest_api_security"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('XML-RPC Protection', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_xmlrpc_security" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_xmlrpc_security', true)); ?> />
                                                <?php echo esc_html__('Protect against XML-RPC pingback attacks', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Disables XML-RPC pingbacks to prevent DDoS attacks.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_xmlrpc_security"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Block XML-RPC Completely', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_block_xmlrpc_completely" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_block_xmlrpc_completely', false)); ?> />
                                                <?php echo esc_html__('Completely disable XML-RPC (not recommended for mobile apps)', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Completely blocks all XML-RPC requests. Only enable if you don\'t use mobile apps or remote publishing.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_block_xmlrpc_completely"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Block Suspicious XML-RPC Methods', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_block_suspicious_methods" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_block_suspicious_methods', true)); ?> />
                                                <?php echo esc_html__('Block suspicious XML-RPC methods (system.multicall, system.listMethods)', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Blocks potentially dangerous XML-RPC methods that can be used for attacks.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_block_suspicious_methods"></div>
                                        </td>
                                    </tr>
                                </table>
                            </div>
                            
                            <!-- Server Hardening Features Tab -->
                            <div class="splg-tab-pane" id="server-hardening">
                                <h3><?php echo esc_html__('Server Hardening Features', 'secureprolabs-guard'); ?></h3>
                                <p class="description"><?php echo esc_html__('Advanced server hardening and information disclosure protection.', 'secureprolabs-guard'); ?></p>
                                
                                <table class="form-table">
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Server Information Hiding', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_server_hardening" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_server_hardening', true)); ?> />
                                                <?php echo esc_html__('Hide version details and block sensitive file requests', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Removes the WordPress version and X-Powered-By header, returns 404 for requests WordPress handles for files such as readme.html, license.txt, .env and backup files, and adds an empty index.php to the uploads folder. Files that exist on disk are usually served by the web server directly, so delete them or block them in your server configuration.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <label style="display:block; margin-top:8px;">
                                                <input type="checkbox" name="secureprolabs_guard_remove_asset_versions" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_remove_asset_versions', false)); ?> />
                                                <?php echo esc_html__('Also remove version numbers from CSS and JavaScript URLs', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Not recommended for most sites: browsers may keep old files after theme and plugin updates.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_server_hardening"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Security Headers', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_security_headers" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_security_headers', true)); ?> />
                                                <?php echo esc_html__('Add enhanced security headers', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Adds X-Content-Type-Options, X-Frame-Options, Referrer-Policy and, on HTTPS, Strict-Transport-Security. X-XSS-Protection is set to 0 because the legacy browser filter it controls is unsafe.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <label style="display:block; margin-top:8px;">
                                                <input type="checkbox" name="secureprolabs_guard_hsts_subdomains" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_hsts_subdomains', false)); ?> />
                                                <?php echo esc_html__('Include subdomains in Strict-Transport-Security', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Only enable this when every subdomain of this domain serves HTTPS. Browsers remember the setting for a year.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_security_headers"></div>
                                        </td>
                                    </tr>
                                </table>
                            </div>
                            
                            <!-- Rate Limiting Features Tab -->
                            <div class="splg-tab-pane" id="rate-limiting">
                                <h3><?php echo esc_html__('Rate Limiting Features', 'secureprolabs-guard'); ?></h3>
                                <p class="description"><?php echo esc_html__('Configure rate limiting for various WordPress functions.', 'secureprolabs-guard'); ?></p>
                                
                                <table class="form-table">
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Login Rate Limiting', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_login_rate_limiting" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_login_rate_limiting', true)); ?> />
                                                <?php echo esc_html__('Rate limit WordPress login attempts', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Blocks IP addresses after multiple failed login attempts.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_login_rate_limiting"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Password Reset Rate Limiting', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_password_reset_rate_limiting" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_password_reset_rate_limiting', true)); ?> />
                                                <?php echo esc_html__('Rate limit password reset requests', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Prevents abuse of password reset functionality.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <?php
                                            // Display password reset attempts in the last hour
                                            global $wpdb;
                                            $table_name = $wpdb->prefix . 'secureprolabs_guard_logs';
                                            $one_hour_ago = get_date_from_gmt(gmdate('Y-m-d H:i:s', time() - HOUR_IN_SECONDS));
                                            $attempt_count = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM %i WHERE event_type = 'password_reset_rate_limiting' AND event_action = 'request' AND created >= %s", $table_name,
                                                $one_hour_ago
                                            ));
                                            ?>
                                            <div class="splg-stats-info">
                                                <p><strong><?php echo esc_html__('Recent Activity:', 'secureprolabs-guard'); ?></strong> 
                                                <?php
                                                /* translators: %d: Number of password reset attempts. */
                                                echo esc_html(sprintf(__('%d password reset attempts in the last hour', 'secureprolabs-guard'), (int) $attempt_count)); ?></p>
                                            </div>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_password_reset_rate_limiting"></div>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Hide Lost Password Link', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_hide_lost_password_link" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_hide_lost_password_link', false)); ?> />
                                                <?php echo esc_html__('Hide the "Lost your password?" link on the login screen', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Completely removes the password reset link from the WordPress login screen for enhanced security.', 'secureprolabs-guard'); ?>
                                            </p>
                                        </td>
                                    </tr>
                                    
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('General Rate Limiting', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_general_rate_limiting" value="1" 
                                                    <?php checked(1, get_option('secureprolabs_guard_general_rate_limiting', true)); ?> />
                                                <?php echo esc_html__('Rate limit contact and registration forms', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Protects against spam and abuse of contact forms and user registration. Set the submission limit under Lockout Settings.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_general_rate_limiting"></div>
                                        </td>
                                    </tr>
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Contact Form Plugins', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <fieldset>
                                                <label style="display:block; margin-bottom:6px;">
                                                    <input type="checkbox" name="secureprolabs_guard_rate_limit_cf7" value="1" 
                                                           <?php checked(1, get_option('secureprolabs_guard_rate_limit_cf7', true)); ?> />
                                                    <?php echo esc_html__('Enable rate limit for Contact Form 7', 'secureprolabs-guard'); ?>
                                                </label>
                                                <label style="display:block; margin-bottom:6px;">
                                                    <input type="checkbox" name="secureprolabs_guard_rate_limit_fluentforms" value="1" 
                                                           <?php checked(1, get_option('secureprolabs_guard_rate_limit_fluentforms', true)); ?> />
                                                    <?php echo esc_html__('Enable rate limit for Fluent Forms', 'secureprolabs-guard'); ?>
                                                </label>
                                                <label style="display:block;">
                                                    <input type="checkbox" name="secureprolabs_guard_rate_limit_elementor" value="1" 
                                                           <?php checked(1, get_option('secureprolabs_guard_rate_limit_elementor', true)); ?> />
                                                    <?php echo esc_html__('Enable rate limit for Elementor Pro Forms', 'secureprolabs-guard'); ?>
                                                </label>
                                            </fieldset>
                                            <p class="description">
                                                <?php echo esc_html__('Choose which form plugins should have rate limiting enforced. Each plugin has its own independent bucket.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_rate_limit_cf7"></div>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_rate_limit_fluentforms"></div>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_rate_limit_elementor"></div>
                                        </td>
                                    </tr>
                                    <tr>
                                        <th scope="row"><?php echo esc_html__('Elementor Pro Anti-Spam', 'secureprolabs-guard'); ?></th>
                                        <td>
                                            <label>
                                                <input type="checkbox" name="secureprolabs_guard_elementor_honeypot" value="1" 
                                                       <?php checked(1, get_option('secureprolabs_guard_elementor_honeypot', true)); ?> />
                                                <?php echo esc_html__('Enable honeypot field detection for Elementor Pro Forms', 'secureprolabs-guard'); ?>
                                            </label>
                                            <p class="description">
                                                <?php echo esc_html__('Automatically detects and blocks spam bots that fill honeypot fields (comments, phone_number, address, email_confirm, human_check). This provides additional protection against automated form spam.', 'secureprolabs-guard'); ?>
                                            </p>
                                            <div class="splg-evidence" data-feature="secureprolabs_guard_elementor_honeypot"></div>
                                        </td>
                                    </tr>
                                </table>
                            </div>
                        </div>
                    </div>
                    
                    <?php 
                    // Create a button group for Save and Cancel - Security Features
                    echo '<p class="submit">';
                    submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false);
                    echo ' <button type="button" class="button splg-cancel-button" style="display: none; margin-left: 10px;">' . esc_html__('Cancel Changes', 'secureprolabs-guard') . '</button>';
                    echo '</p>';
                    ?>
                </form>
                    
                <?php elseif ($settings_subtab === 'lockout'): ?>
                    <!-- Lockout Settings Sub-tab -->
                    <div class="settings-section">
                        <h3><?php echo esc_html__('IP Lockout Configuration', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Configure how long IP addresses are locked out after failed attempts. The system uses a progressive lockout system that increases lockout time with each failure.', 'secureprolabs-guard'); ?></p>
                        
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Initial Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <?php 
                                    $default_lockout_times = array(
                                        'initial' => 0, 
                                        'second' => 30, 
                                        'third' => 60, 
                                        'fourth' => 300, 
                                        'fifth' => 600, 
                                        'max' => 4800, 
                                        'permanent' => 86400
                                    );
                                    $lockout_times = get_option('secureprolabs_guard_lockout_times', $default_lockout_times);
                                    // Ensure all required keys exist
                                    $lockout_times = wp_parse_args($lockout_times, $default_lockout_times);
                                    ?>
                                    <input type="number" name="secureprolabs_guard_lockout_times[initial]" value="<?php echo esc_attr($lockout_times['initial']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds after first failure', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Usually set to 0 for the first failure.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Second Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[second]" value="<?php echo esc_attr($lockout_times['second']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds after second failure', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 30 seconds.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Third Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[third]" value="<?php echo esc_attr($lockout_times['third']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds after third failure', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 60 seconds (1 minute).', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Fourth Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[fourth]" value="<?php echo esc_attr($lockout_times['fourth']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds after fourth failure', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 300 seconds (5 minutes).', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Fifth Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[fifth]" value="<?php echo esc_attr($lockout_times['fifth']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds after fifth failure', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 600 seconds (10 minutes).', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Maximum Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[max]" value="<?php echo esc_attr($lockout_times['max']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds for maximum lockout', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 4800 seconds (80 minutes). At this threshold, use the extended lockout duration.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Permanent Lockout', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_lockout_times[permanent]" value="<?php echo esc_attr($lockout_times['permanent']); ?>" min="0" class="small-text" />
                                    <span><?php echo esc_html__('seconds for extended lockout', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Recommended: 86400 seconds (24 hours). The extended lockout expires automatically.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                        </table>
                        
                        <div class="notice notice-info">
                            <p><strong><?php echo esc_html__('Lockout System Explanation:', 'secureprolabs-guard'); ?></strong></p>
                            <p><?php echo esc_html__('Repeated failures increase the lockout duration up to the extended lockout. Automatic blocks expire.', 'secureprolabs-guard'); ?></p>
                        </div>

                        <?php $form_rate_limit = secureprolabs_guard_form_rate_limit(); ?>
                        <h3><?php echo esc_html__('Form and Registration Limit', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Applies to Contact Form 7, Fluent Forms, Elementor Pro Forms and user registration when rate limiting is enabled. Each IP address can submit up to the limit in each time window. Further submissions are refused until the window ends, with no escalation, so visitors sharing an IP address are not locked out for long.', 'secureprolabs-guard'); ?></p>
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Submissions Allowed', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_form_rate_limit[max]" value="<?php echo esc_attr($form_rate_limit['max']); ?>" min="1" max="100" class="small-text" />
                                    <span><?php echo esc_html__('submissions per IP address', 'secureprolabs-guard'); ?></span>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row"><?php echo esc_html__('Time Window', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="number" name="secureprolabs_guard_form_rate_limit[window]" value="<?php echo esc_attr($form_rate_limit['window']); ?>" min="1" max="1440" class="small-text" />
                                    <span><?php echo esc_html__('minutes', 'secureprolabs-guard'); ?></span>
                                    <p class="description"><?php echo esc_html__('Default: 5 submissions per 10 minutes.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                        </table>
                    </div>
                    
                    <?php 
                    // Create a button group for Save and Cancel - Lockout Settings
                    echo '<p class="submit">';
                    submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false);
                    echo ' <button type="button" class="button splg-cancel-button" style="display: none; margin-left: 10px;">' . esc_html__('Cancel Changes', 'secureprolabs-guard') . '</button>';
                    echo '</p>';
                    ?>
                </form>
                    
                <?php elseif ($settings_subtab === 'notifications'): ?>
                    <!-- Notifications Sub-tab -->
                    <div class="settings-section">
                        <h3><?php echo esc_html__('Email Notifications', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Configure email alerts for security events and lockouts.', 'secureprolabs-guard'); ?></p>
                        
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Enable Admin Notifications', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_notify_admin" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_notify_admin', true)); ?> />
                                        <?php echo esc_html__('Send email notifications to admin for security events', 'secureprolabs-guard'); ?>
                                    </label>
                                    <p class="description">
                                        <?php echo esc_html__('Admin will receive email alerts for blocked access attempts and lockouts.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Notification Email', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="email" name="secureprolabs_guard_notify_email" 
                                           value="<?php echo esc_attr(get_option('secureprolabs_guard_notify_email', get_option('admin_email'))); ?>" 
                                           class="regular-text" />
                                    <p class="description">
                                        <?php echo esc_html__('Email address to receive security notifications. Defaults to admin email.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                        </table>
                        
                        <h3><?php echo esc_html__('Notification Types', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Select which types of security events trigger email notifications.', 'secureprolabs-guard'); ?></p>
                        
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Login Failures', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_notify_login_failures" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_notify_login_failures', true)); ?> />
                                        <?php echo esc_html__('Notify on failed login attempts', 'secureprolabs-guard'); ?>
                                    </label>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('IP Lockouts', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_notify_lockouts" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_notify_lockouts', true)); ?> />
                                        <?php echo esc_html__('Notify when IP addresses are locked out', 'secureprolabs-guard'); ?>
                                    </label>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('XML-RPC Attacks', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_notify_xmlrpc" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_notify_xmlrpc', true)); ?> />
                                        <?php echo esc_html__('Notify on XML-RPC attack attempts', 'secureprolabs-guard'); ?>
                                    </label>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Cron Security', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_notify_cron" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_notify_cron', false)); ?> />
                                        <?php echo esc_html__('Notify on unauthorized cron access attempts', 'secureprolabs-guard'); ?>
                                    </label>
                                </td>
                            </tr>
                        </table>
                    </div>
                    
                    <?php 
                    // Create a button group for Save and Cancel - Notifications
                    echo '<p class="submit">';
                    submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false);
                    echo ' <button type="button" class="button splg-cancel-button" style="display: none; margin-left: 10px;">' . esc_html__('Cancel Changes', 'secureprolabs-guard') . '</button>';
                    echo '</p>';
                    ?>
                </form>
                    
                <?php elseif ($settings_subtab === 'advanced'): ?>
                    <!-- Advanced Settings Sub-tab -->
                    <div class="settings-section">
                        <h3><?php echo esc_html__('Advanced Configuration', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Advanced settings for power users and specific server configurations.', 'secureprolabs-guard'); ?></p>

                        <?php
                        $ip_source = get_option('secureprolabs_guard_ip_source', 'remote_addr');
                        $ip_diag = secureprolabs_guard_ip_diagnostics();
                        ?>
                        <h3 id="client-ip"><?php echo esc_html__('Client IP Detection', 'secureprolabs-guard'); ?></h3>
                        <?php if ($ip_diag['needs_attention']): ?>
                            <div class="notice notice-warning inline">
                                <p><?php echo esc_html__('Your site appears to be behind a proxy or CDN, but SecureProLabs Guard is seeing the proxy\'s address instead of yours. Lockouts would then affect every visitor who comes through that proxy. Choose the matching option below and save.', 'secureprolabs-guard'); ?></p>
                            </div>
                        <?php endif; ?>
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Your IP as Detected', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <code><?php echo esc_html($ip_diag['detected']); ?></code>
                                    <p class="description">
                                        <?php
                                        /* translators: 1: REMOTE_ADDR value, 2: CF-Connecting-IP value, 3: X-Forwarded-For value. */
                                        echo esc_html(sprintf(__('Connection address (REMOTE_ADDR): %1$s. CF-Connecting-IP: %2$s. X-Forwarded-For: %3$s.', 'secureprolabs-guard'),
                                            $ip_diag['remote_addr'] !== '' ? $ip_diag['remote_addr'] : __('none', 'secureprolabs-guard'),
                                            $ip_diag['cf_connecting_ip'] !== '' ? $ip_diag['cf_connecting_ip'] : __('none', 'secureprolabs-guard'),
                                            $ip_diag['x_forwarded_for'] !== '' ? $ip_diag['x_forwarded_for'] : __('none', 'secureprolabs-guard')));
                                        ?>
                                    </p>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row"><?php echo esc_html__('IP Address Source', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <fieldset>
                                        <label style="display:block; margin-bottom:6px;">
                                            <input type="radio" name="secureprolabs_guard_ip_source" value="remote_addr" <?php checked($ip_source, 'remote_addr'); ?> />
                                            <?php echo esc_html__('Direct connection (REMOTE_ADDR). Use when visitors connect straight to your server, or your host already restores visitor IPs.', 'secureprolabs-guard'); ?>
                                        </label>
                                        <label style="display:block; margin-bottom:6px;">
                                            <input type="radio" name="secureprolabs_guard_ip_source" value="cloudflare" <?php checked($ip_source, 'cloudflare'); ?> />
                                            <?php echo esc_html__('Cloudflare. Uses CF-Connecting-IP, but only for connections from Cloudflare\'s published IP ranges.', 'secureprolabs-guard'); ?>
                                        </label>
                                        <label style="display:block;">
                                            <input type="radio" name="secureprolabs_guard_ip_source" value="proxy" <?php checked($ip_source, 'proxy'); ?> />
                                            <?php echo esc_html__('Other reverse proxy or load balancer. Uses X-Forwarded-For, but only for connections from the trusted proxies listed below.', 'secureprolabs-guard'); ?>
                                        </label>
                                    </fieldset>
                                    <p class="description"><?php echo esc_html__('Forwarding headers from any other source are ignored, so visitors cannot fake their address.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row"><?php echo esc_html__('Trusted Proxies', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <textarea name="secureprolabs_guard_trusted_proxies" rows="3" cols="50" class="large-text"><?php echo esc_textarea(get_option('secureprolabs_guard_trusted_proxies', '')); ?></textarea>
                                    <p class="description"><?php echo esc_html__('One IP address or CIDR range per line (IPv4 or IPv6). Used only with the "Other reverse proxy" option.', 'secureprolabs-guard'); ?></p>
                                </td>
                            </tr>
                        </table>

                        <h3><?php echo esc_html__('Cron and Logs', 'secureprolabs-guard'); ?></h3>
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Authorized Cron IPs', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <textarea name="secureprolabs_guard_authorized_cron_ips" rows="3" cols="50" class="large-text"><?php echo esc_textarea(get_option('secureprolabs_guard_authorized_cron_ips', '')); ?></textarea>
                                    <p class="description">
                                        <?php echo esc_html__('Enter one IP address or CIDR range per line. HTTP Cron requests require an allowlisted IP address or the X-SecureProLabs-Guard-Cron header with the configured key. An empty list grants no IP-based access by itself.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Cron Secret Key', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <input type="password" id="secureprolabs-guard-cron-secret-key"
                                           value="<?php echo esc_attr(get_option('secureprolabs_guard_cron_secret_key', '')); ?>" 
                                           class="regular-text" readonly />
                                    <button type="button" class="button splg-generate-cron-key" style="margin-left: 8px;"
                                            data-nonce="<?php echo esc_attr(wp_create_nonce('secureprolabs_guard_admin_action')); ?>">
                                        <?php echo esc_html__('Generate New Key', 'secureprolabs-guard'); ?>
                                    </button>
                                    <button type="button" class="button splg-toggle-cron-key" aria-label="<?php echo esc_attr__('Show or hide key', 'secureprolabs-guard'); ?>">
                                        <?php echo esc_html__('Show', 'secureprolabs-guard'); ?>
                                    </button>
                                    <button type="button" class="button splg-copy-cron-key" aria-label="<?php echo esc_attr__('Copy key to clipboard', 'secureprolabs-guard'); ?>">
                                        <?php echo esc_html__('Copy', 'secureprolabs-guard'); ?>
                                    </button>
                                    <span class="description" style="margin-left:8px; display:inline-block;" id="splg-cron-key-status"></span>
                                    <p class="description">
                                        <?php echo esc_html__('Secret key for cron authentication. Send the key in the X-SecureProLabs-Guard-Cron request header for HTTP schedulers. Rotate any key previously used in a URL.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Log Retention Period', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <select name="secureprolabs_guard_log_retention">
                                        <option value="7" <?php selected(get_option('secureprolabs_guard_log_retention', 30), 7); ?>><?php echo esc_html__('7 days', 'secureprolabs-guard'); ?></option>
                                        <option value="30" <?php selected(get_option('secureprolabs_guard_log_retention', 30), 30); ?>><?php echo esc_html__('30 days', 'secureprolabs-guard'); ?></option>
                                        <option value="90" <?php selected(get_option('secureprolabs_guard_log_retention', 30), 90); ?>><?php echo esc_html__('90 days', 'secureprolabs-guard'); ?></option>
                                        <option value="365" <?php selected(get_option('secureprolabs_guard_log_retention', 30), 365); ?>><?php echo esc_html__('1 year', 'secureprolabs-guard'); ?></option>
                                        <option value="0" <?php selected(get_option('secureprolabs_guard_log_retention', 30), 0); ?>><?php echo esc_html__('Never delete', 'secureprolabs-guard'); ?></option>
                                    </select>
                                    <p class="description">
                                        <?php echo esc_html__('How long to keep security logs. Older logs are deleted automatically once a day.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Debug Mode', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <label>
                                        <input type="checkbox" name="secureprolabs_guard_debug_mode" value="1" 
                                            <?php checked(1, get_option('secureprolabs_guard_debug_mode', false)); ?> />
                                        <?php echo esc_html__('Enable debug logging', 'secureprolabs-guard'); ?>
                                    </label>
                                    <p class="description">
                                        <?php echo esc_html__('Log additional debug information. Only enable for troubleshooting.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                        </table>
                        
                        <h3><?php echo esc_html__('Database Maintenance', 'secureprolabs-guard'); ?></h3>
                        <p class="description"><?php echo esc_html__('Tools for maintaining the plugin database tables.', 'secureprolabs-guard'); ?></p>
                        
                        <table class="form-table">
                            <tr>
                                <th scope="row"><?php echo esc_html__('Clean Old Logs', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <button type="submit" form="splg-clean-logs" class="button"><?php echo esc_html__('Clean Now', 'secureprolabs-guard'); ?></button>
                                    <p class="description">
                                        <?php echo esc_html__('Immediately clean logs older than the retention period.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                            
                            <tr>
                                <th scope="row"><?php echo esc_html__('Reset All Settings', 'secureprolabs-guard'); ?></th>
                                <td>
                                    <button type="submit" form="splg-reset-settings" class="button button-secondary"><?php echo esc_html__('Reset to Defaults', 'secureprolabs-guard'); ?></button>
                                    <p class="description">
                                        <?php echo esc_html__('Reset all plugin settings to their default values. This will not delete logs or lockouts.', 'secureprolabs-guard'); ?>
                                    </p>
                                </td>
                            </tr>
                        </table>
                    </div>
                    
                    <?php 
                    // Create a button group for Save and Cancel - Advanced Settings
                    echo '<p class="submit">';
                    submit_button(__('Save Settings', 'secureprolabs-guard'), 'primary', 'submit', false);
                    echo ' <button type="button" class="button splg-cancel-button" style="display: none; margin-left: 10px;">' . esc_html__('Cancel Changes', 'secureprolabs-guard') . '</button>';
                    echo '</p>';
                    ?>
                </form>
                <?php endif; ?>
        </div>
        <?php if ($settings_subtab === 'advanced'): ?>
            <form id="splg-clean-logs" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="secureprolabs_guard_clean_old_logs">
                <?php wp_nonce_field('secureprolabs_guard_clean_old_logs'); ?>
            </form>
            <form id="splg-reset-settings" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" onsubmit="return confirm('<?php echo esc_js(__('Are you sure you want to reset all settings to defaults? This will not affect logs or lockouts.', 'secureprolabs-guard')); ?>');">
                <input type="hidden" name="action" value="secureprolabs_guard_reset_settings">
                <?php wp_nonce_field('secureprolabs_guard_reset_settings'); ?>
            </form>
        <?php endif; ?>
    </div>
</div>




