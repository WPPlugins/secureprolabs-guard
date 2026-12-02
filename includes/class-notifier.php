<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Notifier {
    
    private $logger;
    
    public function __construct($logger) {
        $this->logger = $logger;
    }
    
    public function notify_admin_lockout($ip, $event_type, $failure_count) {
        if (!$this->should_notify_lockout()) {
            return;
        }
        $to = get_option('secureprolabs_guard_notify_email', get_option('admin_email'));
        /* translators: %s: IP address. */
        $subject = sprintf(__('SecureProLabs Guard: Lockout triggered for IP %s', 'secureprolabs-guard'), $ip);
        $message = sprintf(
            /* translators: 1: IP address, 2: event type, 3: failure count. */
            __('A lockout has been triggered for IP address %1$s due to %2$s events. Failure count: %3$d', 'secureprolabs-guard'),
            $ip, $event_type, $failure_count
        );
        
        wp_mail($to, $subject, $message);
        
        $this->logger->log_event('notification', 'lockout_triggered', 
            'Admin notified about lockout for IP: ' . $ip . ', event: ' . $event_type);
    }
    
    public function notify_admin_permanent_lockout($ip, $event_type) {
        if (!$this->should_notify_lockout()) {
            return;
        }
        $to = get_option('secureprolabs_guard_notify_email', get_option('admin_email'));
        /* translators: %s: IP address. */
        $subject = sprintf(__('SecureProLabs Guard: Permanent lockout triggered for IP %s', 'secureprolabs-guard'), $ip);
        $message = sprintf(
            /* translators: 1: IP address, 2: event type. */
            __('A permanent lockout has been triggered for IP address %1$s due to repeated %2$s events.', 'secureprolabs-guard'),
            $ip, $event_type
        );
        
        wp_mail($to, $subject, $message);
        
        $this->logger->log_event('notification', 'permanent_lockout_triggered', 
            'Admin notified about permanent lockout for IP: ' . $ip . ', event: ' . $event_type);
    }

    private function should_notify_lockout() {
        return get_option('secureprolabs_guard_notify_admin', true) && get_option('secureprolabs_guard_notify_lockouts', true);
    }
}
