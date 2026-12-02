<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_XMLRPC_Security {
    
    private $logger;
    private $lockout_manager;
    
    public function __construct($logger, $lockout_manager) {
        $this->logger = $logger;
        $this->lockout_manager = $lockout_manager;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        if (get_option('secureprolabs_guard_xmlrpc_security', true)) {
            add_filter('xmlrpc_enabled', array($this, 'disable_xmlrpc'));
            add_filter('xmlrpc_methods', array($this, 'disable_pingbacks'));
            add_action('xmlrpc_call', array($this, 'monitor_xmlrpc_access'));
            add_action('init', array($this, 'block_xmlrpc_if_needed'));
        }
    }
    
    public function disable_xmlrpc($enabled) {
        // Check if complete block is enabled in settings
        if (get_option('secureprolabs_guard_block_xmlrpc_completely', false)) {
            return false;
        }
        
        return $enabled;
    }
    
    public function disable_pingbacks($methods) {
        if (get_option('secureprolabs_guard_xmlrpc_security', true)) {
            unset($methods['pingback.ping']);
            unset($methods['pingback.extensions.getPingbacks']);
        }
        return $methods;
    }
    
    /**
     * Block XML-RPC if configured
     */
    public function block_xmlrpc_if_needed() {
        if (!defined('XMLRPC_REQUEST') || !XMLRPC_REQUEST) {
            return;
        }

        if (get_option('secureprolabs_guard_block_xmlrpc_completely', false)) {
            $this->block_xmlrpc_access();
        }
        if ($this->is_suspicious_xmlrpc_request()) {
            $this->block_xmlrpc_request();
        }
    }

    /**
     * Monitor XML-RPC access
     */
    public function monitor_xmlrpc_access($method) {
        $ip = $this->get_client_ip();
        
        // Rate limiting
        if ($this->is_xmlrpc_rate_limited()) {
            $this->block_xmlrpc_request();
        }
        
        // Check for suspicious methods
        if ($this->is_suspicious_method($method)) {
            $this->handle_suspicious_method($method);
        }
        
        // Handle pingback attempts
        if (in_array($method, array('pingback.ping', 'pingback.extensions.getPingbacks'))) {
            $this->log_event('pingback_attempt', 'Pingback attempt detected', $ip);
            $this->lockout_manager->check_and_lock($ip, 'xmlrpc_pingback');
            $this->block_xmlrpc_request();
        }

        $this->log_event('request', 'XML-RPC request: ' . $method . ' from IP: ' . $ip, $ip);
    }
    
    /**
     * Check if XML-RPC request is suspicious
     */
    private function is_suspicious_xmlrpc_request() {
        $ip = $this->get_client_ip();
        $transient_key = 'secureprolabs_guard_xmlrpc_count_' . $ip;
        $request_count = get_transient($transient_key);
        
        if (false === $request_count) {
            set_transient($transient_key, 1, MINUTE_IN_SECONDS * 5);
            return false;
        }
        
        $request_count++;
        set_transient($transient_key, $request_count, MINUTE_IN_SECONDS * 5);
        
        // More than 20 requests in 5 minutes is suspicious
        if ($request_count > 20) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Check if XML-RPC is rate limited
     */
    private function is_xmlrpc_rate_limited() {
        $ip = $this->get_client_ip();
        $transient_key = 'secureprolabs_guard_xmlrpc_rate_' . $ip;
        $request_count = get_transient($transient_key);
        
        if (false === $request_count) {
            set_transient($transient_key, 1, MINUTE_IN_SECONDS);
            return false;
        }
        
        $request_count++;
        
        // Max 10 XML-RPC requests per minute
        if ($request_count > 10) {
            return true;
        }
        
        set_transient($transient_key, $request_count, MINUTE_IN_SECONDS);
        return false;
    }
    
    /**
     * Check if method is suspicious
     */
    private function is_suspicious_method($method) {
        $suspicious_methods = array(
            'system.multicall',
            'system.listMethods',
            'pingback.ping',
            'pingback.extensions.getPingbacks'
        );
        
        return in_array($method, $suspicious_methods);
    }
    
    /**
     * Handle suspicious method
     */
    private function handle_suspicious_method($method) {
        $ip = $this->get_client_ip();
        
        $this->log_event('suspicious_method',
            'Suspicious XML-RPC method: ' . $method, $ip);
        
        if (get_option('secureprolabs_guard_block_suspicious_methods', true)) {
            $this->block_xmlrpc_request();
        }
    }
    
    /**
     * Block XML-RPC access
     */
    public function block_xmlrpc_access() {
        if (!defined('XMLRPC_REQUEST') || !XMLRPC_REQUEST) {
            return;
        }

        $ip = $this->get_client_ip();
        $this->log_event('blocked',
            'XML-RPC access blocked from IP: ' . $ip, $ip);

        if (get_option('secureprolabs_guard_notify_admin', true) && get_option('secureprolabs_guard_notify_xmlrpc', true)
            && $this->reserve_event_slot('secureprolabs_guard_xmlrpc_mail_after', 15 * MINUTE_IN_SECONDS)) {
            $this->notify_admin_xmlrpc_blocked($ip);
        }

        status_header(403);
        exit('Forbidden');
    }

    /**
     * Block XML-RPC request
     */
    private function block_xmlrpc_request() {
        $ip = $this->get_client_ip();
        
        $this->log_event('rate_limited',
            'XML-RPC request rate limited from IP: ' . $ip, $ip);
        
        // Send 429 Too Many Requests
        status_header(429);
        exit('Too Many Requests');
    }
    
    /**
     * Notify admin about blocked XML-RPC access
     */
    private function notify_admin_xmlrpc_blocked($ip) {
        $admin_email = get_option('secureprolabs_guard_notify_email', get_option('admin_email'));
        
        $subject = '[SecureProLabs Guard] XML-RPC Access Blocked';
        $message = sprintf(
            "XML-RPC access blocked from IP: %s\n\n" .
            "Time: %s\n" .
            "Site: %s",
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
    
    private function log_event($action, $details, $ip) {
        if ($this->reserve_event_slot('secureprolabs_guard_xmlrpc_log_after', MINUTE_IN_SECONDS)) {
            $this->logger->log_event('xmlrpc_security', $action, $details, $ip);
        }
    }

    private function reserve_event_slot($key, $interval) {
        global $wpdb;

        $now = time();
        $next = $wpdb->get_var($wpdb->prepare(
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            $key
        ));
        if ($wpdb->last_error !== '' || (int) $next > $now) {
            return false;
        }

        if ($next === null) {
            return 1 === $wpdb->query($wpdb->prepare(
                "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %d, 'no')",
                $key, $now + $interval
            ));
        }

        return 1 === $wpdb->query($wpdb->prepare(
            "UPDATE {$wpdb->options} SET option_value = %d WHERE option_name = %s AND CAST(option_value AS UNSIGNED) <= %d",
            $now + $interval, $key, $now
        ));
    }

    private function get_client_ip() {
        return secureprolabs_guard_client_ip();
    }
}
