<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Password_Reset_Rate_Limiting {
    
    private $logger;
    private $lockout_manager;
    private $request_decisions = array();
    
    public function __construct($logger, $lockout_manager) {
        $this->logger = $logger;
        $this->lockout_manager = $lockout_manager;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        if (!get_option('secureprolabs_guard_password_reset_rate_limiting', true)) {
            return;
        }
        add_action('retrieve_password', array($this, 'track_password_reset_request'));
        add_filter('allow_password_reset', array($this, 'check_password_reset_lockout'), 10, 2);
    }
    
    public function track_password_reset_request($username) {
        $ip = $this->get_client_ip();
        
        $this->logger->log_event('password_reset_rate_limiting', 'request', 
            'Password reset request for username: ' . $username, $ip);
        
        $user = get_user_by('login', $username);
        if ($user) {
            $this->request_decisions[$user->ID] = $this->lockout_manager->allow_password_reset_request($ip);
        }
    }
    
    public function check_password_reset_lockout($allow, $user_id) {
        $ip = $this->get_client_ip();
        
        // Use the decision for this request, even if it started a new cooldown.
        if (isset($this->request_decisions[$user_id])) {
            $blocked = !$this->request_decisions[$user_id];
            unset($this->request_decisions[$user_id]);
        } else {
            $blocked = $this->lockout_manager->is_locked_out($ip, 'password_reset');
        }

        if ($blocked) {
            $this->logger->log_event('password_reset_rate_limiting', 'blocked', 
                'Password reset attempt blocked due to lockout for IP: ' . $ip, $ip);
            
            return false;
        }
        
        return $allow;
    }
    
    private function get_client_ip() {
        return secureprolabs_guard_client_ip();
    }
}
