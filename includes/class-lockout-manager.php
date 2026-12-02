<?php
/**
 * SecureProLabs Guard Lockout Manager Class
 * Security hardened version
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_Lockout_Manager {
    
    private $logger;
    private $notifier;
    public const ATTEMPT_WINDOW = 86400;
    
    public function __construct($logger, $notifier) {
        $this->logger = $logger;
        $this->notifier = $notifier;
        
        $this->init_hooks();
    }
    
    private function init_hooks() {
        add_action('admin_init', array($this, 'schedule_cleanup'));
        add_action('secureprolabs_guard_lockout_expiry_check', array($this, 'cleanup_expired_lockouts'));
    }

    public function schedule_cleanup() {
        if (!wp_next_scheduled('secureprolabs_guard_lockout_expiry_check')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'secureprolabs_guard_lockout_expiry_check');
        }
    }
    
    public function create_lockout_table() {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $charset_collate = $wpdb->get_charset_collate();
        
        $sql = "CREATE TABLE $table_name (
            id mediumint(9) NOT NULL AUTO_INCREMENT,
            ip_address varchar(45) NOT NULL,
            event_type varchar(50) NOT NULL,
            failure_count smallint NOT NULL DEFAULT 0,
            lockout_expiry int NOT NULL DEFAULT 0,
            permanent tinyint(1) NOT NULL DEFAULT 0,
            created datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
            modified datetime DEFAULT '0000-00-00 00:00:00' NOT NULL,
            PRIMARY KEY  (id),
            KEY ip_address (ip_address),
            KEY event_type (event_type)
        ) $charset_collate;";
        
        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
        dbDelta($sql);
    }
    
    public function check_and_lock($ip, $event_type) {
        return $this->record_attempt($ip, $event_type) !== null;
    }

    public function allow_password_reset_request($ip) {
        return $this->record_attempt($ip, 'password_reset', true) === false;
    }

    /**
     * Return whether this request is blocked, or null if recording failed.
     */
    private function record_attempt($ip, $event_type, $allow_expired_recovery = false) {
        global $wpdb;
        
        // Input validation
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }
        
        $event_type = sanitize_text_field($event_type);
        if (empty($event_type)) {
            return null;
        }
        
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        $lock_name = hash('sha256', DB_NAME . ':' . $table_name . ':' . $ip . ':' . $event_type);
        if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 2)', $lock_name)) !== '1') {
            return null;
        }

        try {
            $now = time();
            $lockout = $wpdb->get_row($wpdb->prepare(
                'SELECT * FROM %i WHERE ip_address = %s AND event_type = %s
                ORDER BY (permanent = 1 AND lockout_expiry = 0) DESC, (lockout_expiry > %d) DESC, modified DESC, id DESC LIMIT 1',
                $table_name, $ip, $event_type, $now
            ));
            if ($lockout && self::record_is_active($lockout, $now)) {
                return true;
            }

            $defaults = array(
                'initial' => 0, 'second' => 30, 'third' => 60, 'fourth' => 300,
                'fifth' => 600, 'max' => 4800, 'permanent' => 86400
            );
            $settings = wp_parse_args(get_option('secureprolabs_guard_lockout_times', $defaults), $defaults);
            foreach ($defaults as $key => $default) {
                $settings[$key] = is_numeric($settings[$key])
                    ? max(0, min(self::ATTEMPT_WINDOW, (int) $settings[$key])) : $default;
            }

            $modified = $lockout ? strtotime(get_gmt_from_date($lockout->modified) . ' UTC') : 0;
            $recent = $lockout && max($modified, (int) $lockout->lockout_expiry) >= $now - self::ATTEMPT_WINDOW;
            // The first request after expiry may proceed while starting the next cooldown.
            $recovering = $allow_expired_recovery && $recent && (int) $lockout->lockout_expiry > 0;
            $failure_count = $recent ? min(32767, (int) $lockout->failure_count + 1) : 1;
            $steps = array('initial', 'second', 'third', 'fourth', 'fifth');
            if ($failure_count <= count($steps)) {
                $duration = $settings[$steps[$failure_count - 1]];
            } else {
                $previous = max($settings['fifth'], (int) $lockout->lockout_expiry - $modified);
                $duration = $previous * 2;
                if ($duration >= $settings['max']) {
                    $duration = $settings['permanent'];
                }
            }

            $record = array(
                'failure_count' => $failure_count,
                'lockout_expiry' => $duration ? $now + $duration : 0,
                'permanent' => 0,
                'modified' => current_time('mysql')
            );
            if ($lockout) {
                $result = $wpdb->update($table_name, $record, array('id' => $lockout->id));
            } else {
                $result = $wpdb->insert($table_name, $record + array(
                    'ip_address' => $ip,
                    'event_type' => $event_type,
                    'created' => $record['modified']
                ));
            }
        } finally {
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock_name));
        }

        if ($result !== false && $duration > 0 && $failure_count >= 3) {
            $this->notifier->notify_admin_lockout($ip, $event_type, $failure_count);
        }

        return $result === false ? null : ($duration > 0 && !$recovering);
    }

    private static function record_is_active($lockout, $now) {
        return (int) $lockout->lockout_expiry > $now
            || ($lockout->permanent && (int) $lockout->lockout_expiry === 0);
    }

    public function is_locked_out($ip, $event_type) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        return (bool) $wpdb->get_var($wpdb->prepare(
            'SELECT id FROM %i WHERE ip_address = %s AND event_type = %s
            AND (lockout_expiry > %d OR (permanent = 1 AND lockout_expiry = 0)) LIMIT 1',
            $table_name, $ip, $event_type, time()
        ));
    }

    public function cleanup_expired_lockouts() {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        
        $cutoff = time() - self::ATTEMPT_WINDOW;
        $modified_cutoff = get_date_from_gmt(gmdate('Y-m-d H:i:s', $cutoff));
        $wpdb->query($wpdb->prepare(
            'DELETE FROM %i WHERE lockout_expiry < %d AND modified < %s
            AND NOT (permanent = 1 AND lockout_expiry = 0) LIMIT 500',
            $table_name, $cutoff, $modified_cutoff
        ));
    }

    /**
     * Fixed window limit for form submissions and registrations.
     *
     * Allows $max submissions per IP in a window of $window seconds. The next
     * submission in the same window is refused and a lockout row is written
     * until the window ends, so it shows on the Lockouts screen and can be
     * released there. There is no escalation, so ordinary use from a shared
     * IP address recovers when the window ends.
     *
     * @return bool True when this submission must be refused.
     */
    public function form_limit_exceeded($ip, $event_type, $max, $window) {
        $ip = secureprolabs_guard_normalize_ip($ip);
        $event_type = sanitize_key($event_type);
        $max = max(1, (int) $max);
        $window = max(60, (int) $window);
        if ($ip === '' || $event_type === '') {
            return false;
        }

        global $wpdb;
        $key = self::rate_key($ip, $event_type);

        // Serialize the read, increment and write for this IP and bucket. Without
        // the lock, simultaneous submissions read the same count and one increment
        // is lost, so the limit would not hold under concurrent requests. A named
        // database lock is used (as in record_attempt) because it works across PHP
        // processes and with persistent object caches.
        $lock_name = hash('sha256', DB_NAME . ':' . $wpdb->prefix . ':' . $key);
        if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 2)', $lock_name)) !== '1') {
            // Fail open: a visitor is never refused because the lock was busy.
            return false;
        }

        try {
            $now = time();
            $state = get_transient($key);
            if (!is_array($state) || !isset($state['start'], $state['count']) || (int) $state['start'] + $window <= $now) {
                $state = array('start' => $now, 'count' => 0);
            }
            $state['count'] = (int) $state['count'] + 1;
            $window_end = (int) $state['start'] + $window;
            set_transient($key, $state, max(1, $window_end - $now));
        } finally {
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock_name));
        }

        if ($state['count'] <= $max) {
            return false;
        }
        if ($state['count'] === $max + 1) {
            $this->write_window_lockout($ip, $event_type, $state['count'], $window_end);
        }
        return true;
    }

    public static function rate_key($ip, $event_type) {
        return 'secureprolabs_guard_rl_' . md5($event_type . '|' . $ip);
    }

    public static function reset_rate_counter($ip, $event_type) {
        $ip = secureprolabs_guard_normalize_ip($ip);
        if ($ip !== '') {
            delete_transient(self::rate_key($ip, sanitize_key($event_type)));
        }
    }

    private function write_window_lockout($ip, $event_type, $count, $expiry) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'secureprolabs_guard_lockouts';
        $record = array(
            'failure_count' => min(32767, (int) $count),
            'lockout_expiry' => (int) $expiry,
            'permanent' => 0,
            'modified' => current_time('mysql'),
        );
        $existing = $wpdb->get_var($wpdb->prepare(
            'SELECT id FROM %i WHERE ip_address = %s AND event_type = %s ORDER BY id DESC LIMIT 1',
            $table_name, $ip, $event_type
        ));
        if ($existing) {
            $wpdb->update($table_name, $record, array('id' => (int) $existing));
        } else {
            $wpdb->insert($table_name, $record + array(
                'ip_address' => $ip,
                'event_type' => $event_type,
                'created' => $record['modified'],
            ));
        }
        $this->notifier->notify_admin_lockout($ip, $event_type, (int) $count);
    }
    
    /**
     * Unlock an IP address (admin function)
     */
    public function unlock_ip($ip, $event_type) {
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
        
        self::reset_rate_counter($ip, $event_type);

        if ($result !== false) {
            $this->logger->log_event('admin_action', 'ip_unlocked', 
                'Admin unlocked IP: ' . $ip . ' for event: ' . $event_type);
        }
        
        return $result !== false;
    }
}

/**
 * Form and registration submission limit: max submissions per window (minutes).
 */
function secureprolabs_guard_form_rate_limit() {
    $value = get_option('secureprolabs_guard_form_rate_limit', array());
    $value = is_array($value) ? $value : array();
    $max = isset($value['max']) ? (int) $value['max'] : 5;
    $window = isset($value['window']) ? (int) $value['window'] : 10;
    return array(
        'max' => max(1, min(100, $max)),
        'window' => max(1, min(1440, $window)),
    );
}
