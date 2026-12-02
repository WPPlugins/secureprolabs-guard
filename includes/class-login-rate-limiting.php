<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Login_Rate_Limiting {
    
    private $logger;
    private $lockout_manager;
    /** Core authentication callbacks removed for this request, to be put back afterwards. */
    private $removed_core_auth = array();
    
    public function __construct($logger, $lockout_manager) {
        $this->logger = $logger;
        $this->lockout_manager = $lockout_manager;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        if (get_option('secureprolabs_guard_login_rate_limiting', true)) {
            add_action('wp_login_failed', array($this, 'track_login_failure'));
            add_action('wp_login', array($this, 'track_successful_login'), 10, 2);
            add_filter('authenticate', array($this, 'skip_password_check_when_locked'), 1, 3);
            add_filter('authenticate', array($this, 'check_login_attempt'), 30, 3);
            add_action('login_message', array($this, 'login_message'));
        }
    }
    
    public function track_login_failure($username) {
        $ip = $this->get_client_ip();
        
        $this->logger->log_event('login_rate_limiting', 'failed_attempt', 
            'Failed login attempt for username: ' . $username . ', User Agent: ' . 
            $this->get_user_agent(), $ip);
        
        $this->lockout_manager->check_and_lock($ip, 'login_failure');
    }
    
    /**
     * Log successful login
     */
    public function track_successful_login($username, $user) {
        $ip = $this->get_client_ip();
        
        $this->logger->log_event('login_rate_limiting', 'successful_login', 
            'Successful login for username: ' . $username . ', User Agent: ' . 
            $this->get_user_agent(), $ip);
        
        // Clear any existing lockouts for this IP
        $this->clear_lockout($ip);
    }
    
    /**
     * Skip core password verification for blocked IPs.
     *
     * Core checks passwords at priority 20, so a locked out IP would still cost
     * a password hash on every attempt. Removing those callbacks avoids that
     * work; check_login_attempt() at priority 30 returns the lockout error and
     * puts them back, so nothing later in the same request loses them.
     */
    public function skip_password_check_when_locked($user, $username, $password) {
        $ip = $this->get_client_ip();
        if ($this->is_permanently_blocked($ip) || $this->lockout_manager->is_locked_out($ip, 'login_failure')) {
            foreach (array('wp_authenticate_username_password', 'wp_authenticate_email_password', 'wp_authenticate_application_password') as $callback) {
                // remove_filter() is true only when the callback was registered, so
                // only callbacks removed here are restored.
                if (remove_filter('authenticate', $callback, 20)) {
                    $this->removed_core_auth[] = $callback;
                }
            }
        }
        return $user;
    }

    /**
     * Put back the core callbacks removed by skip_password_check_when_locked().
     */
    private function restore_core_auth() {
        foreach ($this->removed_core_auth as $callback) {
            add_filter('authenticate', $callback, 20, 3);
        }
        $this->removed_core_auth = array();
    }

    /**
     * Check login attempt
     */
    public function check_login_attempt($user, $username, $password) {
        $this->restore_core_auth();
        $ip = $this->get_client_ip();
        
        // Check if IP is permanently blocked
        if ($this->is_permanently_blocked($ip)) {
            $this->logger->log_event('login_rate_limiting', 'permanent_block_attempt', 
                'Login attempt from permanently blocked IP: ' . $ip . ', username: ' . $username, $ip);
            
            return new WP_Error('permanent_block', 
                wp_kses(__('<strong>ERROR</strong>: Your IP address has been permanently blocked.', 'secureprolabs-guard'), array('strong' => array())));
        }
        
        // Check if IP is currently locked out
        if ($this->lockout_manager->is_locked_out($ip, 'login_failure')) {
            $this->logger->log_event('login_rate_limiting', 'blocked', 
                'Login attempt blocked due to lockout for IP: ' . $ip, $ip);
            
            return new WP_Error('temporary_lockout', 
                wp_kses(__('<strong>ERROR</strong>: Too many failed login attempts. Please try again later.', 'secureprolabs-guard'), array('strong' => array())));
        }
        
        return $user;
    }
    
    /**
     * Add login message
     */
    public function login_message($message) {
        if (isset($_GET['lockout'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only checks whether the lockout notice flag is present; changes no data.
            $message = '<div id="login_error">' . 
                      wp_kses(__('<strong>ERROR</strong>: Too many failed login attempts. Please try again later.', 'secureprolabs-guard'), array('strong' => array())) . 
                      '</div>';
        }
        
        return $message;
    }
    
    /**
     * Check if IP is permanently blocked
     */
    private function is_permanently_blocked($ip) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        return (bool) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM %i WHERE ip_address = %s AND event_type = 'login_failure' AND permanent = 1 AND lockout_expiry = 0",
            $table_name, $ip
        ));
    }
    
    /**
     * Clear lockout for IP
     */
    private function clear_lockout($ip) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $wpdb->delete(
            $table_name,
            array('ip_address' => $ip, 'event_type' => 'login_failure'),
            array('%s', '%s')
        );
    }
    
    private function get_user_agent() {
        return isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT'])
            ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';
    }

    private function get_client_ip() {
        return secureprolabs_guard_client_ip();
    }
}
