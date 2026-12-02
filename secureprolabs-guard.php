<?php
/**
 * Plugin Name: SecureProLabs Guard
 * Description: Login lockouts, brute force protection, form rate limiting, security headers and hardening for single-site WordPress.
 * Version: 2.4.5
 * Requires at least: 7.0
 * Requires PHP: 8.2
 * Author: SecureProLabs
 * Author URI: https://secureprolabs.com
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: secureprolabs-guard
 * Modified 2026-12-02: legacy-data comment wording only; behavior unchanged.
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// If this file is called directly, abort.
if (!defined('WPINC')) {
    die;
}

// Check on every load as updates and site conversion can bypass activation hooks.
if (is_multisite()) {
    register_activation_hook(__FILE__, 'secureprolabs_guard_reject_multisite_activation');
    add_action('admin_notices', 'secureprolabs_guard_multisite_notice');
    add_action('network_admin_notices', 'secureprolabs_guard_multisite_notice');
    return;
}

function secureprolabs_guard_reject_multisite_activation() {
    wp_die(
        esc_html__('SecureProLabs Guard supports single-site WordPress installations only and cannot be activated on multisite.', 'secureprolabs-guard'),
        '',
        array('back_link' => true)
    );
}

function secureprolabs_guard_multisite_notice() {
    if (current_user_can('activate_plugins')) {
        echo '<div class="notice notice-error"><p>'
            . esc_html__('SecureProLabs Guard is inactive on multisite. Deactivate the plugin in the network or site plugin list.', 'secureprolabs-guard')
            . '</p></div>';
    }
}

// Define plugin constants
define('SECUREPROLABS_GUARD_VERSION', '2.4.5');
define('SECUREPROLABS_GUARD_PLUGIN_URL', plugin_dir_url(__FILE__));
define('SECUREPROLABS_GUARD_PLUGIN_DIR', plugin_dir_path(__FILE__));

require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/client-ip.php';

// Include required files
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-cron-security.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-xmlrpc-security.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-login-rate-limiting.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-rest-api-security.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-password-reset-rate-limiting.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-general-rate-limiting.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-lockout-manager.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-logger.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-notifier.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-server-hardening.php';
require_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'includes/class-migration.php';

/**
 * Main plugin class
 */
class SecureProLabs_Guard {
    
    private $cron_security;
    private $xmlrpc_security;
    private $login_rate_limiting;
    private $rest_api_security;
    private $password_reset_rate_limiting;
    private $general_rate_limiting;
    private $lockout_manager;
    private $logger;
    private $notifier;
    private $server_hardening;
    private $fresh_install = false;
    
    public function __construct() {
        $this->fresh_install = $this->is_fresh_install();
        if (!$this->fresh_install) {
            $this->init_components();
        }
        $this->setup_hooks();
        new SecureProLabs_Guard_Migration();
    }

    /**
     * Recognize existing installations before activation can add any defaults.
     */
    private function is_fresh_install() {
        $basename = plugin_basename(__FILE__);
        if (in_array($basename, (array) get_option('active_plugins', array()), true)
            || array_key_exists($basename, (array) get_option('recently_activated', array()))) {
            return false;
        }

        global $wpdb;
        // Data from this plugin or an eligible previous installation means an existing installation.
        foreach (array('secureprolabs_guard_', 'securewp_pro_') as $prefix) {
            $existing = $wpdb->get_var($wpdb->prepare(
                'SELECT option_name FROM %i WHERE option_name LIKE %s LIMIT 1',
                $wpdb->options,
                $wpdb->esc_like($prefix) . '%'
            ));
            if ($wpdb->last_error !== '' || $existing !== null) {
                return false;
            }
            foreach (array('logs', 'lockouts') as $suffix) {
                $table = $wpdb->get_var($wpdb->prepare(
                    'SHOW TABLES LIKE %s',
                    $wpdb->esc_like($wpdb->prefix . $prefix . $suffix)
                ));
                if ($wpdb->last_error !== '' || $table !== null) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Persist the balanced profile only before a first activation.
     */
    private function add_fresh_install_defaults() {
        $defaults = array(
            'secureprolabs_guard_cron_security' => false,
            'secureprolabs_guard_xmlrpc_security' => false,
            'secureprolabs_guard_login_rate_limiting' => true,
            'secureprolabs_guard_rest_api_security' => false,
            'secureprolabs_guard_password_reset_rate_limiting' => false,
            'secureprolabs_guard_hide_lost_password_link' => false,
            'secureprolabs_guard_general_rate_limiting' => false,
            'secureprolabs_guard_rate_limit_cf7' => false,
            'secureprolabs_guard_rate_limit_fluentforms' => false,
            'secureprolabs_guard_rate_limit_elementor' => false,
            'secureprolabs_guard_elementor_honeypot' => false,
            'secureprolabs_guard_server_hardening' => false,
            'secureprolabs_guard_security_headers' => false,
            'secureprolabs_guard_remove_asset_versions' => false,
            'secureprolabs_guard_hsts_subdomains' => false,
            'secureprolabs_guard_block_xmlrpc_completely' => false,
            'secureprolabs_guard_block_suspicious_methods' => false,
            'secureprolabs_guard_lockout_times' => array(
                'initial' => 0, 'second' => 0, 'third' => 0, 'fourth' => 0,
                'fifth' => 30, 'max' => 4800, 'permanent' => 86400,
            ),
            'secureprolabs_guard_notify_admin' => false,
            'secureprolabs_guard_notify_email' => get_option('admin_email'),
            'secureprolabs_guard_notify_login_failures' => true,
            'secureprolabs_guard_notify_lockouts' => true,
            'secureprolabs_guard_notify_xmlrpc' => true,
            'secureprolabs_guard_notify_cron' => false,
            'secureprolabs_guard_authorized_cron_ips' => '',
            'secureprolabs_guard_log_retention' => 30,
            'secureprolabs_guard_debug_mode' => false,
            'secureprolabs_guard_form_rate_limit' => array('max' => 5, 'window' => 10),
            'secureprolabs_guard_ip_source' => 'remote_addr',
            'secureprolabs_guard_trusted_proxies' => '',
        );
        foreach ($defaults as $option => $value) {
            // Use 0/1 so a cached false cannot be mistaken for an absent option.
            add_option($option, is_bool($value) ? (int) $value : $value);
        }
        add_option('secureprolabs_guard_cron_secret_key', wp_generate_password(32, false), '', false);
    }

    /**
     * AJAX: Return evidence URLs/snippets for a given feature key
     */
    public function ajax_get_evidence() {
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => __('Insufficient permissions', 'secureprolabs-guard')), 403);
        }
        if (!wp_verify_nonce($this->request_text($_POST, '_ajax_nonce'), 'secureprolabs_guard_admin_action')) {
            wp_send_json_error(array('message' => __('Invalid nonce', 'secureprolabs-guard')), 400);
        }
        $feature = sanitize_key($this->request_text($_POST, 'feature'));
        $base = home_url('/');
        $html = '';
        switch ($feature) {
            case 'secureprolabs_guard_cron_security':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url($base . 'wp-cron.php') . '" target="_blank">' . esc_html__('wp-cron.php (verify unauthorized calls do not execute jobs)', 'secureprolabs-guard') . '</a></li>'
                    . '<li>' . esc_html__('Verify authorized cron using the X-SecureProLabs-Guard-Cron header and confirm a scheduled job runs.', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_xmlrpc_security':
            case 'secureprolabs_guard_block_xmlrpc_completely':
            case 'secureprolabs_guard_block_suspicious_methods':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url($base . 'xmlrpc.php') . '" target="_blank">' . esc_html__('xmlrpc.php (should be blocked or limited)', 'secureprolabs-guard') . '</a></li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_rest_api_security':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url($base . 'wp-json/wp/v2/users') . '" target="_blank">' . esc_html__('/wp-json/wp/v2/users (should require auth / be restricted)', 'secureprolabs-guard') . '</a></li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_login_rate_limiting':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url($base . 'wp-login.php') . '" target="_blank">' . esc_html__('wp-login.php (failed attempts should lock out)', 'secureprolabs-guard') . '</a></li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_password_reset_rate_limiting':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url(add_query_arg('action', 'lostpassword', $base . 'wp-login.php')) . '" target="_blank">' . esc_html__('wp-login.php?action=lostpassword', 'secureprolabs-guard') . '</a></li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_general_rate_limiting':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><a href="' . esc_url(add_query_arg('action', 'register', $base . 'wp-login.php')) . '" target="_blank">' . esc_html__('wp-login.php?action=register', 'secureprolabs-guard') . '</a></li>'
                    . '<li>' . esc_html__('For CF7/Fluent Forms, open any page containing the form and submit rapidly to trigger limits.', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_rate_limit_cf7':
                $html = '<ul class="splg-evidence-list">'
                    . '<li>' . esc_html__('On a test form, verify that a rate-limited Contact Form 7 submission shows a retry message and sends no enquiry email.', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_rate_limit_fluentforms':
                $html = '<ul class="splg-evidence-list">'
                    . '<li>' . esc_html__('Open any page with a Fluent Form. Rapid submissions should show a global validation error.', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_rate_limit_elementor':
                $html = '<ul class="splg-evidence-list">'
                    . '<li>' . esc_html__('Open any page with an Elementor Pro Form. Rapid submissions should show a validation error.', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_elementor_honeypot':
                $html = '<ul class="splg-evidence-list">'
                    . '<li><strong>' . esc_html__('To add honeypot protection:', 'secureprolabs-guard') . '</strong></li>'
                    . '<li>' . esc_html__('1. Edit your Elementor Pro Form', 'secureprolabs-guard') . '</li>'
                    . '<li>' . esc_html__('2. Add a hidden text field with ID: "comments", "phone_number", "address", "email_confirm", or "human_check"', 'secureprolabs-guard') . '</li>'
                    . '<li>' . esc_html__('3. Set the field CSS to: position:absolute;left:-9999px;opacity:0;', 'secureprolabs-guard') . '</li>'
                    . '<li>' . esc_html__('4. Human users won\'t see it, but bots will fill it and get blocked automatically', 'secureprolabs-guard') . '</li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_server_hardening':
                $html = '<ul class="splg-evidence-list">'
                    . '<li>' . esc_html__('Requests for files such as readme.html, license.txt, .env or .bak files that reach WordPress return 404 and are logged.', 'secureprolabs-guard') . '</li>'
                    . '<li>' . esc_html__('Files that exist on disk are usually served directly by Apache or Nginx before WordPress runs. Delete them, or block them in your server configuration.', 'secureprolabs-guard') . '</li>'
                    . '<li><a href="' . esc_url($base . 'readme.html') . '" target="_blank">' . esc_html__('Check readme.html on your site', 'secureprolabs-guard') . '</a></li>'
                    . '</ul>';
                break;
            case 'secureprolabs_guard_security_headers':
                $html = '<ul class="splg-evidence-list">'
                    . '<li>' . esc_html__('Open browser dev tools → Network tab → Check response headers for:', 'secureprolabs-guard') . '</li>'
                    . '<li>• X-Content-Type-Options: nosniff</li>'
                    . '<li>• X-Frame-Options: SAMEORIGIN</li>'
                    . '<li>• X-XSS-Protection: 0</li>'
                    . '<li>• Referrer-Policy: strict-origin-when-cross-origin</li>'
                    . '<li>• Strict-Transport-Security (HTTPS only, subdomains optional)</li>'
                    . '</ul>';
                break;
            default:
                $html = '';
        }

        wp_send_json_success(array('html' => $html));
    }
    
    private function init_components() {
        $this->logger = new SecureProLabs_Guard_Logger();
        $this->notifier = new SecureProLabs_Guard_Notifier($this->logger);
        $this->lockout_manager = new SecureProLabs_Guard_Lockout_Manager($this->logger, $this->notifier);
        
        $this->cron_security = new SecureProLabs_Guard_Cron_Security($this->logger);
        $this->xmlrpc_security = new SecureProLabs_Guard_XMLRPC_Security($this->logger, $this->lockout_manager);
        $this->login_rate_limiting = new SecureProLabs_Guard_Login_Rate_Limiting($this->logger, $this->lockout_manager);
        $this->rest_api_security = new SecureProLabs_Guard_REST_API_Security($this->logger);
        $this->password_reset_rate_limiting = new SecureProLabs_Guard_Password_Reset_Rate_Limiting($this->logger, $this->lockout_manager);
        $this->general_rate_limiting = new SecureProLabs_Guard_General_Rate_Limiting($this->logger, $this->lockout_manager);
        $this->server_hardening = new SecureProLabs_Guard_Server_Hardening($this->logger);
    }
    
    private function setup_hooks() {
        register_activation_hook(__FILE__, array($this, 'activate'));
        register_deactivation_hook(__FILE__, array($this, 'deactivate'));
        
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'setup_settings'));
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_assets'));
        // Secure admin actions
        add_action('admin_post_secureprolabs_guard_clean_old_logs', array($this, 'handle_clean_old_logs'));
        add_action('admin_post_secureprolabs_guard_reset_settings', array($this, 'handle_reset_settings'));
        foreach (array('clear_logs', 'export_logs', 'lockout_ip', 'unlock_ip', 'delete_lockout') as $action) {
            add_action('admin_post_secureprolabs_guard_' . $action, array($this, 'handle_dashboard_action'));
        }
        // AJAX actions
        add_action('wp_ajax_secureprolabs_guard_generate_cron_key', array($this, 'ajax_generate_cron_key'));
        add_action('wp_ajax_secureprolabs_guard_get_evidence', array($this, 'ajax_get_evidence'));
        
        // Hide lost password link if option is enabled
        add_filter('lost_password_html_link', array($this, 'maybe_hide_lost_password_link'));

        // Daily maintenance: log retention and uploads index.
        add_action('secureprolabs_guard_cleanup_logs', array($this, 'run_daily_maintenance'));
        add_action('admin_init', array($this, 'schedule_daily_maintenance'));
    }

    public function schedule_daily_maintenance() {
        if (!wp_next_scheduled('secureprolabs_guard_cleanup_logs')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'secureprolabs_guard_cleanup_logs');
        }
    }

    /**
     * Delete logs older than the retention period and keep the uploads index in place.
     */
    public function run_daily_maintenance() {
        $this->delete_old_logs();
        if (get_option('secureprolabs_guard_server_hardening', true)) {
            SecureProLabs_Guard_Server_Hardening::ensure_uploads_index();
        }
    }

    /**
     * Delete logs older than the retention setting in batches.
     *
     * @return int|false|null Rows deleted, false on a database error, null when retention is "Never delete".
     */
    private function delete_old_logs() {
        global $wpdb;
        $days = (int) get_option('secureprolabs_guard_log_retention', 30);
        if ($days <= 0) {
            return null;
        }
        $table_name = $wpdb->prefix . 'secureprolabs_guard_logs';
        $threshold = get_date_from_gmt(gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS)));
        $deleted = 0;
        for ($batch = 0; $batch < 50; $batch++) {
            $result = $wpdb->query($wpdb->prepare('DELETE FROM %i WHERE created < %s LIMIT 5000', $table_name, $threshold));
            if ($result === false) {
                return false;
            }
            $deleted += (int) $result;
            if ($result < 5000) {
                break;
            }
        }
        return $deleted;
    }

    public function activate() {
        if ($this->fresh_install) {
            $this->add_fresh_install_defaults();
            $this->init_components();
            $this->fresh_install = false;
        }
        // Create required database tables
        $this->logger->create_log_table();
        $this->lockout_manager->create_lockout_table();
        $this->lockout_manager->schedule_cleanup();
        $this->schedule_daily_maintenance();
        
        // Set default options
        add_option('secureprolabs_guard_cron_security', true);
        add_option('secureprolabs_guard_cron_secret_key', wp_generate_password(32, false), '', false);
        add_option('secureprolabs_guard_xmlrpc_security', true);
        add_option('secureprolabs_guard_login_rate_limiting', true);
        add_option('secureprolabs_guard_rest_api_security', true);
        add_option('secureprolabs_guard_password_reset_rate_limiting', true);
        add_option('secureprolabs_guard_hide_lost_password_link', false);
        add_option('secureprolabs_guard_general_rate_limiting', true);
        // Per-plugin toggles for form rate limiting
        add_option('secureprolabs_guard_rate_limit_cf7', true);
        add_option('secureprolabs_guard_rate_limit_fluentforms', true);
        add_option('secureprolabs_guard_rate_limit_elementor', true);
        add_option('secureprolabs_guard_elementor_honeypot', true);
        
        // Server hardening options
        add_option('secureprolabs_guard_server_hardening', true);
        add_option('secureprolabs_guard_security_headers', true);
        add_option('secureprolabs_guard_remove_asset_versions', false);
        add_option('secureprolabs_guard_hsts_subdomains', false);
        add_option('secureprolabs_guard_form_rate_limit', array('max' => 5, 'window' => 10));
        add_option('secureprolabs_guard_ip_source', 'remote_addr');
        add_option('secureprolabs_guard_trusted_proxies', '');
        
        // Set default lockout times (0, 30s, 1m, 5m, then double, after 80 mins = 24 hrs)
        add_option('secureprolabs_guard_lockout_times', array(
            'initial' => 0,      // 0 seconds after first failure
            'second' => 30,      // 30 seconds after second failure
            'third' => 60,       // 1 minute after third failure
            'fourth' => 300,     // 5 minutes after fourth failure
            'fifth' => 600,      // 10 minutes after fifth failure (doubled from 5m)
            'max' => 4800,       // 80 minutes (4800 seconds) - threshold for 24h lockout
            'permanent' => 86400 // 24 hours (86400 seconds) after 80 minute threshold
        ));
    }
    
    public function deactivate() {
        // Clean up scheduled events if any
        wp_clear_scheduled_hook('secureprolabs_guard_cleanup_logs');
        wp_clear_scheduled_hook('secureprolabs_guard_lockout_expiry_check');
    }
    
    public function add_admin_menu() {
        add_menu_page(
            __('SecureProLabs Guard Settings', 'secureprolabs-guard'),
            __('SecureProLabs Guard', 'secureprolabs-guard'),
            'manage_options',
            'secureprolabs-guard',
            array($this, 'display_settings_page'),
            'dashicons-shield-alt',
            60 // Position before Appearance (which is at 60)
        );
        
        // Add submenu for lockout management
        add_submenu_page(
            'secureprolabs-guard',
            __('Lockout Management', 'secureprolabs-guard'),
            __('Lockouts', 'secureprolabs-guard'),
            'manage_options',
            'secureprolabs-guard-lockouts',
            array($this, 'display_lockouts_page')
        );
        
        // Add submenu for security logs
        add_submenu_page(
            'secureprolabs-guard',
            __('Security Logs', 'secureprolabs-guard'),
            __('Logs', 'secureprolabs-guard'),
            'manage_options',
            'secureprolabs-guard-logs',
            array($this, 'display_logs_page')
        );

    }
    
    public function display_settings_page() {
        include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/admin-tabs.php';
    }
    
    public function display_lockouts_page() {
        include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/admin-tabs.php';
    }
    
    public function display_logs_page() {
        include_once SECUREPROLABS_GUARD_PLUGIN_DIR . 'admin/partials/admin-tabs.php';
    }
    
    public function setup_settings() {
        add_filter('allowed_options', array($this, 'exclude_cron_secret_from_settings_save'));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_cron_security', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_xmlrpc_security', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_block_xmlrpc_completely', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_block_suspicious_methods', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_login_rate_limiting', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_rest_api_security', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_password_reset_rate_limiting', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_hide_lost_password_link', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_general_rate_limiting', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_rate_limit_cf7', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_rate_limit_fluentforms', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_rate_limit_elementor', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_elementor_honeypot', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_server_hardening', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_security_headers', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_remove_asset_versions', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_security_settings', 'secureprolabs_guard_hsts_subdomains', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_lockout_settings', 'secureprolabs_guard_lockout_times', array(
            'type' => 'array',
            'sanitize_callback' => array($this, 'sanitize_lockout_times'),
        ));
        register_setting('secureprolabs_guard_lockout_settings', 'secureprolabs_guard_form_rate_limit', array(
            'type' => 'array',
            'sanitize_callback' => array($this, 'sanitize_form_rate_limit'),
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_admin', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_email', array(
            'type' => 'string',
            'sanitize_callback' => array($this, 'sanitize_notification_email'),
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_login_failures', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_lockouts', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_xmlrpc', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_notification_settings', 'secureprolabs_guard_notify_cron', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_authorized_cron_ips', array(
            'type' => 'string',
            'sanitize_callback' => array($this, 'sanitize_cron_ips'),
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_cron_secret_key', array(
            'type' => 'string',
            'sanitize_callback' => array($this, 'sanitize_cron_secret'),
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_log_retention', array(
            'type' => 'integer',
            'sanitize_callback' => array($this, 'sanitize_log_retention'),
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_debug_mode', array(
            'type'              => 'boolean',
            'sanitize_callback' => array($this, 'sanitize_checkbox'),
            'default'           => false,
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_ip_source', array(
            'type' => 'string',
            'sanitize_callback' => array($this, 'sanitize_ip_source'),
        ));
        register_setting('secureprolabs_guard_advanced_settings', 'secureprolabs_guard_trusted_proxies', array(
            'type' => 'string',
            'sanitize_callback' => array($this, 'sanitize_trusted_proxies'),
        ));
    }

    /**
     * Sanitize a checkbox setting to 1 (on) or 0 (off).
     */
    public function sanitize_checkbox($value) {
        return in_array($value, array(true, 1, '1', 'on', 'yes'), true) ? 1 : 0;
    }

    public function sanitize_lockout_times($value) {
        $defaults = array('initial' => 0, 'second' => 30, 'third' => 60, 'fourth' => 300,
            'fifth' => 600, 'max' => 4800, 'permanent' => 86400);
        $saved = get_option('secureprolabs_guard_lockout_times', $defaults);
        $saved = is_array($saved) ? $saved : array();
        $value = is_array($value) ? $value : array();
        foreach ($defaults as $key => $default) {
            $previous = $saved[$key] ?? $default;
            $duration = $value[$key] ?? null;
            $defaults[$key] = (is_int($duration) || (is_string($duration) && ctype_digit($duration))) && $duration >= 0
                ? min(SecureProLabs_Guard_Lockout_Manager::ATTEMPT_WINDOW, (int) $duration)
                : $previous;
        }
        return $defaults;
    }

    public function sanitize_form_rate_limit($value) {
        $value = is_array($value) ? $value : array();
        $saved = secureprolabs_guard_form_rate_limit();
        $max = isset($value['max']) && is_scalar($value['max']) && ctype_digit((string) $value['max'])
            ? (int) $value['max'] : $saved['max'];
        $window = isset($value['window']) && is_scalar($value['window']) && ctype_digit((string) $value['window'])
            ? (int) $value['window'] : $saved['window'];
        return array(
            'max' => max(1, min(100, $max)),
            'window' => max(1, min(1440, $window)),
        );
    }

    public function sanitize_ip_source($value) {
        return in_array($value, array('remote_addr', 'cloudflare', 'proxy'), true)
            ? $value : get_option('secureprolabs_guard_ip_source', 'remote_addr');
    }

    public function sanitize_trusted_proxies($value) {
        return $this->sanitize_ip_list($value, 'secureprolabs_guard_trusted_proxies');
    }

    private function sanitize_ip_list($value, $option) {
        if (!is_string($value)) {
            return get_option($option, '');
        }
        $valid = array();
        foreach (preg_split('/\r\n|\r|\n/', $value) as $entry) {
            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }
            if (!secureprolabs_guard_valid_ip_or_cidr($entry)) {
                add_settings_error($option, $option . '_invalid',
                    __('Enter one valid IP address or CIDR range per line.', 'secureprolabs-guard'));
                return get_option($option, '');
            }
            $valid[] = $entry;
        }
        return implode("\n", $valid);
    }

    public function sanitize_notification_email($value) {
        if (is_string($value) && is_email($value)) {
            return sanitize_email($value);
        }
        return get_option('secureprolabs_guard_notify_email', get_option('admin_email'));
    }

    public function sanitize_cron_ips($value) {
        return $this->sanitize_ip_list($value, 'secureprolabs_guard_authorized_cron_ips');
    }

    public function exclude_cron_secret_from_settings_save($options) {
        $group = 'secureprolabs_guard_advanced_settings';
        if (isset($options[$group])) {
            $options[$group] = array_diff($options[$group], array('secureprolabs_guard_cron_secret_key'));
        }
        return $options;
    }

    public function sanitize_cron_secret($value) {
        $saved = get_option('secureprolabs_guard_cron_secret_key', '');
        if (is_string($value) && $value !== '' && !preg_match('/[\x00-\x1f\x7f]/', $value)) {
            return $value;
        }
        return $saved;
    }

    public function sanitize_log_retention($value) {
        if ((is_int($value) || is_string($value)) && in_array((string) $value, array('0', '7', '30', '90', '365'), true)) {
            return (int) $value;
        }
        return get_option('secureprolabs_guard_log_retention', 30);
    }

    private function request_text($fields, $key, $default = '') {
        return isset($fields[$key]) && is_string($fields[$key])
            ? sanitize_text_field(wp_unslash($fields[$key]))
            : $default;
    }

    private function valid_date($value) {
        return preg_match('/\A(\d{4})-(\d{2})-(\d{2})\z/', $value, $parts)
            && checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1]);
    }

    /**
     * Enqueue admin assets (CSS/JS) and localize variables
     */
    public function enqueue_admin_assets($hook_suffix) {
        // Only load on our plugin pages to keep admin light
        $is_guard_page = in_array($hook_suffix, array(
            'toplevel_page_secureprolabs-guard', get_plugin_page_hookname('secureprolabs-guard-lockouts', 'secureprolabs-guard'),
            get_plugin_page_hookname('secureprolabs-guard-logs', 'secureprolabs-guard'),
        ), true);
        if (!$is_guard_page) {
            return;
        }

        // Styles
        wp_enqueue_style(
            'secureprolabs-guard-admin',
            SECUREPROLABS_GUARD_PLUGIN_URL . 'admin/css/admin.css',
            array(),
            SECUREPROLABS_GUARD_VERSION
        );

        // Scripts
        wp_enqueue_script(
            'secureprolabs-guard-admin',
            SECUREPROLABS_GUARD_PLUGIN_URL . 'admin/js/admin.js',
            array('jquery'),
            SECUREPROLABS_GUARD_VERSION,
            true
        );

        // Localize for AJAX and UI strings
        wp_localize_script('secureprolabs-guard-admin', 'SecureProLabsGuard', array(
            'ajax_url' => admin_url('admin-ajax.php'),
            'nonce'    => wp_create_nonce('secureprolabs_guard_admin_action'),
            'i18n'     => array(
                'generating' => __('Generating…', 'secureprolabs-guard'),
                'generated'  => __('New key generated', 'secureprolabs-guard'),
                'generate'   => __('Generate New Key', 'secureprolabs-guard'),
                'error'      => __('Error generating key', 'secureprolabs-guard'),
                'confirmUnlock'  => __('Are you sure you want to unlock this IP address?', 'secureprolabs-guard'),
                'confirmDelete'  => __('Are you sure you want to delete this lockout record?', 'secureprolabs-guard'),
                'confirmLockout' => __('Are you sure you want to lockout this IP address?', 'secureprolabs-guard'),
            ),
        ));
    }

    /**
     * Hide the lost password link if the option is enabled
     */
    public function maybe_hide_lost_password_link($html_link) {
        // Check if the option to hide the lost password link is enabled
        if (get_option('secureprolabs_guard_hide_lost_password_link', false)) {
            return ''; // Return empty string to hide the link
        }
        
        return $html_link; // Return the original link if not hidden
    }
    
    /**
     * Helper method to unlock IP address
     */
    public function unlock_ip_address($ip, $event_type) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $result = $wpdb->update(
            $table_name,
            array(
                'permanent' => 0,
                'failure_count' => 0,
                'lockout_expiry' => 0,
                'modified' => current_time('mysql')
            ),
            array(
                'ip_address' => $ip,
                'event_type' => $event_type
            )
        );
        
        SecureProLabs_Guard_Lockout_Manager::reset_rate_counter($ip, $event_type);

        if ($result > 0) {
            $this->logger->log_event('admin_action', 'ip_unlocked',
                'Admin unlocked IP: ' . $ip . ' for event: ' . $event_type);
        }

        return $result > 0;
    }

    private function require_admin_post($action) {
        $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
            ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '';
        if (!current_user_can('manage_options') || $method !== 'POST'
            || !wp_verify_nonce($this->request_text($_POST, '_wpnonce'), $action)) {
            wp_die(esc_html__('Unauthorized request', 'secureprolabs-guard'), '', array('response' => 403));
        }
        // Nonce and capability were verified above; values are sanitized by request_text().
        return $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    }

    public function handle_dashboard_action() {
        $action = substr(current_filter(), strlen('admin_post_'));
        $fields = $this->require_admin_post($action);
        $tab = 'logs';

        switch ($action) {
            case 'secureprolabs_guard_clear_logs':
                $tab = $this->request_text($fields, 'return_tab') === 'overview' ? 'overview' : 'logs';
                $result = $this->clear_security_logs();
                $notice = $result ? 'logs_cleared' : 'logs_clear_failed';
                break;
            case 'secureprolabs_guard_export_logs':
                $this->export_security_logs();
                return;
            case 'secureprolabs_guard_lockout_ip':
                $ip = secureprolabs_guard_normalize_ip($this->request_text($fields, 'ip'));
                $result = $ip !== '' && $this->lockout_ip_manually($ip);
                $notice = $result ? 'manual_attempt_recorded' : 'manual_attempt_failed';
                break;
            case 'secureprolabs_guard_unlock_ip':
                $tab = 'lockouts';
                $ip = $this->request_text($fields, 'ip');
                $event_type = $this->request_text($fields, 'event_type');
                $result = filter_var($ip, FILTER_VALIDATE_IP) && $event_type !== '' && strlen($event_type) <= 50
                    && $this->unlock_ip_address($ip, $event_type);
                $notice = $result ? 'lockout_unlocked' : 'lockout_change_failed';
                break;
            case 'secureprolabs_guard_delete_lockout':
                $tab = 'lockouts';
                $lockout_id = filter_var($this->request_text($fields, 'lockout_id'), FILTER_VALIDATE_INT,
                    array('options' => array('min_range' => 1)));
                $result = $lockout_id !== false && $this->delete_lockout_by_id($lockout_id);
                $notice = $result ? 'lockout_deleted' : 'lockout_change_failed';
                break;
            default:
                wp_die(esc_html__('Unknown action.', 'secureprolabs-guard'), '', array('response' => 400));
        }

        $this->redirect_admin_action($tab, $notice);
    }

    private function redirect_admin_action($tab, $notice, $subtab = '') {
        $query = array('page' => 'secureprolabs-guard', 'tab' => $tab, 'splg_notice' => $notice);
        if ($subtab !== '') {
            $query['subtab'] = $subtab;
        }
        wp_safe_redirect(add_query_arg($query, admin_url('admin.php')));
        exit;
    }

    /**
     * AJAX: Generate a new Cron Secret Key without redirect
     */
    public function ajax_generate_cron_key() {
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => __('Insufficient permissions', 'secureprolabs-guard')), 403);
        }
        // Validate nonce
        if (!wp_verify_nonce($this->request_text($_POST, '_ajax_nonce'), 'secureprolabs_guard_admin_action')) {
            wp_send_json_error(array('message' => __('Invalid nonce', 'secureprolabs-guard')), 400);
        }

        $key = wp_generate_password(32, false);
        if (!update_option('secureprolabs_guard_cron_secret_key', $key)
            && get_option('secureprolabs_guard_cron_secret_key') !== $key) {
            wp_send_json_error(array('message' => __('The Cron secret key could not be saved.', 'secureprolabs-guard')), 500);
        }

        wp_send_json_success(array(
            'key'     => $key,
            'message' => __('Cron Secret Key regenerated successfully.', 'secureprolabs-guard'),
        ));
    }

    /**
     * Admin-post: Clean old logs based on retention setting
     */
    public function handle_clean_old_logs() {
        $this->require_admin_post('secureprolabs_guard_clean_old_logs');
        $result = $this->delete_old_logs();
        $notice = $result === null ? 'logs_cleanup_disabled' : ($result === false ? 'logs_cleanup_failed' : 'logs_cleaned');
        $this->redirect_admin_action('settings', $notice, 'advanced');
    }

    public function handle_reset_settings() {
        $this->require_admin_post('secureprolabs_guard_reset_settings');
        $result = $this->reset_settings_to_defaults();
        $this->redirect_admin_action('settings', $result ? 'settings_reset' : 'settings_reset_failed', 'advanced');
    }

    /**
     * Reset options to default values
     */
    private function reset_settings_to_defaults() {
        $defaults = array(
            'secureprolabs_guard_cron_security' => true,
            'secureprolabs_guard_xmlrpc_security' => true,
            'secureprolabs_guard_login_rate_limiting' => true,
            'secureprolabs_guard_rest_api_security' => true,
            'secureprolabs_guard_password_reset_rate_limiting' => true,
            'secureprolabs_guard_hide_lost_password_link' => false,
            'secureprolabs_guard_general_rate_limiting' => true,
            'secureprolabs_guard_rate_limit_cf7' => true,
            'secureprolabs_guard_rate_limit_fluentforms' => true,
            'secureprolabs_guard_rate_limit_elementor' => true,
            'secureprolabs_guard_elementor_honeypot' => true,
            'secureprolabs_guard_block_xmlrpc_completely' => false,
            'secureprolabs_guard_block_suspicious_methods' => true,
            'secureprolabs_guard_lockout_times' => array(
                'initial' => 0, 'second' => 30, 'third' => 60, 'fourth' => 300,
                'fifth' => 600, 'max' => 4800, 'permanent' => 86400,
            ),
            'secureprolabs_guard_notify_admin' => true,
            'secureprolabs_guard_notify_email' => get_option('admin_email'),
            'secureprolabs_guard_notify_login_failures' => true,
            'secureprolabs_guard_notify_lockouts' => true,
            'secureprolabs_guard_notify_xmlrpc' => true,
            'secureprolabs_guard_notify_cron' => false,
            'secureprolabs_guard_authorized_cron_ips' => '',
            'secureprolabs_guard_log_retention' => 30,
            'secureprolabs_guard_debug_mode' => false,
            'secureprolabs_guard_remove_asset_versions' => false,
            'secureprolabs_guard_hsts_subdomains' => false,
            'secureprolabs_guard_form_rate_limit' => array('max' => 5, 'window' => 10),
        );
        if (!get_option('secureprolabs_guard_cron_secret_key')) {
            $defaults['secureprolabs_guard_cron_secret_key'] = wp_generate_password(32, false);
        }

        $success = true;
        foreach ($defaults as $option => $value) {
            update_option($option, $value);
            $saved = get_option($option);
            $matches = is_bool($value) ? in_array($saved, array($value, (int) $value, (string) (int) $value, (string) $value), true)
                : (is_array($value) ? $saved === $value : is_scalar($saved) && (string) $saved === (string) $value);
            if (!$matches) {
                $success = false;
            }
        }
        return $success;
    }

    /**
     * Helper method to unlock lockout by ID
     */
    public function unlock_lockout_by_id($lockout_id) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $result = $wpdb->update(
            $table_name,
            array(
                'permanent' => 0,
                'failure_count' => 0,
                'lockout_expiry' => 0,
                'modified' => current_time('mysql')
            ),
            array('id' => $lockout_id)
        );
        
        if ($result !== false) {
            $lockout = $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', $table_name, $lockout_id));
            if ($lockout) {
                SecureProLabs_Guard_Lockout_Manager::reset_rate_counter($lockout->ip_address, $lockout->event_type);
                $this->logger->log_event('admin_action', 'lockout_unlocked', 
                    'Admin unlocked lockout ID: ' . $lockout_id . ' for IP: ' . $lockout->ip_address);
            }
        }
        
        return $result !== false;
    }
    
    /**
     * Helper method to delete lockout by ID
     */
    public function delete_lockout_by_id($lockout_id) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $lockout = $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', $table_name, $lockout_id));
        if ($lockout) {
            SecureProLabs_Guard_Lockout_Manager::reset_rate_counter($lockout->ip_address, $lockout->event_type);
        }
        
        $result = $wpdb->delete($table_name, array('id' => $lockout_id), array('%d'));
        
        if ($result > 0 && $lockout) {
            $this->logger->log_event('admin_action', 'lockout_deleted', 
                'Admin deleted lockout ID: ' . $lockout_id . ' for IP: ' . $lockout->ip_address);
        }
        
        return $result > 0;
    }
    
    /**
     * Helper method to clear security logs
     */
    public function clear_security_logs() {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_logs';
        
        $result = $wpdb->query($wpdb->prepare('DELETE FROM %i', $table_name));
        
        if ($result !== false) {
            $this->logger->log_event('admin_action', 'logs_cleared', 
                'Admin cleared all security logs');
        }
        
        return $result !== false;
    }
    
    /**
     * Helper method to export security logs
     */
    public function export_security_logs() {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_logs';
        
        $logs = $wpdb->get_results($wpdb->prepare('SELECT * FROM %i ORDER BY created DESC', $table_name));
        if ($wpdb->last_error !== '') {
            wp_die(esc_html__('Security logs could not be exported.', 'secureprolabs-guard'), '', array('response' => 500));
        }
        
        $filename = 'secureprolabs-guard-logs-' . gmdate('Y-m-d-H-i-s') . '.csv';
        
        header('Content-Type: text/csv');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        
        $output = fopen('php://output', 'w');
        
        // CSV headers
        $this->write_csv_row($output, array('ID', 'Event Type', 'Event Action', 'Details', 'IP Address', 'Created'));
        
        // CSV data
        foreach ($logs as $log) {
            $this->write_csv_row($output, array(
                $log->id,
                $this->csv_text($log->event_type),
                $this->csv_text($log->event_action),
                $this->csv_text($log->details),
                $this->csv_text($log->ip_address),
                $this->csv_text($log->created)
            ));
        }
        
        // Request shutdown closes the php://output response stream.
        exit;
    }
    
    private function write_csv_row($output, $fields) {
        return fputcsv($output, $fields, ',', '"', PHP_VERSION_ID >= 70400 ? '' : '\\');
    }

    private function csv_text($value) {
        $value = (string) $value;
        if (preg_match('/\A(?:[\x00-\x20]*[=+\-@]|[\x00-\x1f]|\xef\xbb\xbf)/', $value)
            || preg_match('/\A[\s\p{Z}\p{Cf}]*[=+\-@＝＋－＠]/u', $value)) {
            return "'" . $value;
        }
        return $value;
    }

    /**
     * Helper method to manually lockout IP
     */
    public function lockout_ip_manually($ip) {
        if ($this->lockout_manager && $this->lockout_manager->check_and_lock($ip, 'manual_admin_lockout')) {
            $this->logger->log_event('admin_action', 'manual_lockout',
                'Admin requested a manual lockout for IP: ' . $ip);
            return true;
        }
        return false;
    }
}

// Initialize the plugin
$secureprolabs_guard = new SecureProLabs_Guard();
