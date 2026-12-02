<?php
/** Modified 2026-12-02: legacy-header comment wording only; behavior unchanged. */
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Cron_Security {
    
    private $logger;
    
    public function __construct($logger) {
        $this->logger = $logger;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        if (get_option('secureprolabs_guard_cron_security', true)) {
            add_filter('cron_request', array($this, 'secure_cron_requests'), 10, 1);
            add_action('init', array($this, 'protect_wp_cron'));
        }
    }
    
    public function secure_cron_requests($cron_request) {
        // Add authentication to cron requests
        // Use the configured secret key from settings
        $key = get_option('secureprolabs_guard_cron_secret_key', '');
        if (!is_string($key) || $key === '') {
            $key = wp_generate_password(32, false);
            update_option('secureprolabs_guard_cron_secret_key', $key);
        }
        
        $cron_request['args']['headers']['X-SecureProLabs-Guard-Cron'] = $key;
        
        return $cron_request;
    }
    
    /**
     * Protect wp-cron.php from direct access
     */
    public function protect_wp_cron() {
        if (PHP_SAPI !== 'cli' && defined('DOING_CRON') && DOING_CRON) {
            if (!$this->is_authorized_cron_request()) {
                $this->block_cron_access();
            }
        }
    }
    
    /**
     * Check if cron request is authorized
     */
    private function is_authorized_cron_request() {
        // Check authorized IPs (configured in settings, merged with filter)
        $authorized_ips = array();
        $option_ips_raw = get_option('secureprolabs_guard_authorized_cron_ips', '');
        if (is_string($option_ips_raw) && $option_ips_raw !== '') {
            $lines = preg_split('/\r\n|\r|\n/', $option_ips_raw);
            foreach ($lines as $line) {
                $entry = trim($line);
                if ($entry === '') {
                    continue;
                }
                // Accept plain IP or CIDR notation (IPv4 or IPv6)
                if (secureprolabs_guard_valid_ip_or_cidr($entry)) {
                    $authorized_ips[] = $entry;
                }
            }
        }
        // Allow developers to extend via filter
        $authorized_ips = apply_filters('secureprolabs_guard_authorized_cron_ips', $authorized_ips);
        if ($this->ip_in_list($this->get_client_ip(), $authorized_ips)) {
            return true;
        }
        
        // The legacy header keeps external schedulers working on migrated sites.
        $key = '';
        foreach (array('HTTP_X_SECUREPROLABS_GUARD_CRON', 'HTTP_X_SECUREWP_CRON') as $header) {
            if (isset($_SERVER[$header]) && is_string($_SERVER[$header])) {
                $key = sanitize_text_field(wp_unslash($_SERVER[$header]));
                break;
            }
        }
        $stored_key = get_option('secureprolabs_guard_cron_secret_key', '');

        return is_string($stored_key) && $stored_key !== ''
            && is_string($key) && hash_equals($stored_key, $key);
    }

    /**
     * Check if an IP matches any entry from a list of IPs or CIDR ranges
     */
    private function ip_in_list($ip, $list) {
        return $ip !== '0.0.0.0' && secureprolabs_guard_ip_matches($ip, $list);
    }
    
    /**
     * Block cron access
     */
    private function block_cron_access() {
        $ip = $this->get_client_ip();
        
        // Log the blocked attempt
        $this->logger->log_event('cron_security', 'blocked', 
            'Unauthorized cron access attempt from IP: ' . $ip, $ip);
        
        // Notify admin if enabled, at most once per hour
        if (get_option('secureprolabs_guard_notify_admin', true) && get_option('secureprolabs_guard_notify_cron', false)
            && !get_transient('secureprolabs_guard_cron_mail_sent')) {
            set_transient('secureprolabs_guard_cron_mail_sent', 1, HOUR_IN_SECONDS);
            $this->notify_admin_cron_blocked($ip);
        }
        
        // Send 403 Forbidden
        wp_die(esc_html__('Forbidden', 'secureprolabs-guard'), esc_html__('Access Denied', 'secureprolabs-guard'), array('response' => 403));
    }
    
    /**
     * Notify admin about blocked cron access
     */
    private function notify_admin_cron_blocked($ip) {
        $admin_email = get_option('secureprolabs_guard_notify_email', get_option('admin_email'));
        
        $subject = '[SecureProLabs Guard] Cron Access Blocked';
        $message = sprintf(
            "Unauthorized wp-cron.php access blocked from IP: %s\n\n" .
            "Time: %s\n" .
            "Site: %s\n\n" .
            "You can configure authorized IPs in the SecureProLabs Guard settings.",
            $ip,
            current_time('mysql'),
            get_site_url()
        );
        
        wp_mail(
            $admin_email,
            $subject,
            $message,
            array('Content-Type: text/plain; charset=UTF-8')
        );
    }
    
    /**
     * Get client IP address
     */
    private function get_client_ip() {
        return secureprolabs_guard_client_ip();
    }
}
