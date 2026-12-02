<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_General_Rate_Limiting {
    
    private $logger;
    private $lockout_manager;
    
    public function __construct($logger, $lockout_manager) {
        $this->logger = $logger;
        $this->lockout_manager = $lockout_manager;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        if (!get_option('secureprolabs_guard_general_rate_limiting', true)) {
            return;
        }
        // Contact form 7 integration
        add_action('wpcf7_before_send_mail', array($this, 'check_contact_form_rate_limit'), 9, 3);
        
        // Fluent Forms integration - validate before submission and block if rate limited
        // This filter allows us to add a global validation error that prevents submission.
        // Works even if Fluent Forms is not active; the filter simply won't run.
        add_filter('fluentform/validation_errors', array($this, 'check_fluentform_rate_limit'), 10, 3);
        
        // Elementor Pro Forms integration - validate before submission
        add_action('elementor_pro/forms/validation', array($this, 'check_elementor_pro_rate_limit'), 10, 2);
        
        // Registration form rate limiting
        add_action('register_post', array($this, 'check_registration_rate_limit'), 10, 3);
    }
    
    public function check_contact_form_rate_limit($contact_form, &$abort, $submission) {
        $ip = $this->get_client_ip();
        
        // Respect settings: master toggle and per-plugin toggle for CF7
        if (!get_option('secureprolabs_guard_general_rate_limiting', true) || !get_option('secureprolabs_guard_rate_limit_cf7', true)) {
            return; // Do nothing if disabled
        }
        
        if ($this->is_rate_limited($ip, 'contact_form_cf7')) {
            $this->logger->log_event('general_rate_limiting', 'blocked', 
                'CF7 submission blocked by the submission limit for IP: ' . $ip, $ip);
            
            $abort = true;
            // CF7 6.1.2's Stripe callback does not honor the abort flag.
            remove_action('wpcf7_before_send_mail', 'wpcf7_stripe_before_send_mail', 10);
            $submission->set_response(__('Too many submissions. Please wait a moment before trying again.', 'secureprolabs-guard'));
            return;
        }
    }
    
    /**
     * Fluent Forms rate limiting: runs during validation and injects a global error when locked out.
     * 
     * @param array $errors    Existing validation errors
     * @param array $formData  Submitted form data
     * @param object $form     Form model/object
     * @return array           Validation errors (possibly with a global error added)
     */
    public function check_fluentform_rate_limit($errors, $formData, $form) {
        $ip = $this->get_client_ip();
        
        // Respect settings: master toggle and per-plugin toggle for Fluent Forms
        if (!get_option('secureprolabs_guard_general_rate_limiting', true) || !get_option('secureprolabs_guard_rate_limit_fluentforms', true)) {
            return $errors; // Do nothing if disabled
        }
        
        if ($this->is_rate_limited($ip, 'contact_form_fluentforms')) {
            $this->logger->log_event('general_rate_limiting', 'blocked',
                'Fluent Forms submission blocked by the submission limit for IP: ' . $ip, $ip);
            // Add a global error to prevent submission
            if (!isset($errors['global']) || !is_array($errors['global'])) {
                $errors['global'] = array();
            }
            $errors['global'][] = __('Too many form submissions. Please try again later.', 'secureprolabs-guard');
            return $errors;
        }

        return $errors;
    }
    
    /**
     * Elementor Pro Forms rate limiting: runs during validation and adds error when locked out.
     * Also includes honeypot field detection for additional spam protection.
     * 
     * @param object $record       The form record object
     * @param object $ajax_handler The Ajax handler object
     */
    public function check_elementor_pro_rate_limit($record, $ajax_handler) {
        $ip = $this->get_client_ip();
        
        // Respect settings: master toggle and per-plugin toggle for Elementor Pro
        if (!get_option('secureprolabs_guard_general_rate_limiting', true) || !get_option('secureprolabs_guard_rate_limit_elementor', true)) {
            return; // Do nothing if disabled
        }
        
        // Check for honeypot field (common spam bot detection) - only if enabled
        if (get_option('secureprolabs_guard_elementor_honeypot', true)) {
            $raw_fields = $record->get('fields');
            if (!empty($raw_fields)) {
                foreach ($raw_fields as $field_id => $field_data) {
                    // Look for common honeypot field names
                    if (in_array($field_id, array('comments', 'phone_number', 'address', 'email_confirm', 'human_check')) 
                        && !empty($field_data['value'])) {
                        $this->logger->log_event('general_rate_limiting', 'blocked',
                            'Elementor Pro form submission blocked due to honeypot field filled for IP: ' . $ip, $ip);
                        
                        // Block silently for bots - don't reveal the honeypot
                        $ajax_handler->add_error('general', __('Form submission failed. Please try again.', 'secureprolabs-guard'));
                        return;
                    }
                }
            }
        }
        
        // Rate limiting check
        if ($this->is_rate_limited($ip, 'contact_form_elementor')) {
            $this->logger->log_event('general_rate_limiting', 'blocked',
                'Elementor Pro form submission blocked by the submission limit for IP: ' . $ip, $ip);
            
            // Add validation error to prevent form submission
            $ajax_handler->add_error('rate_limit', __('Too many form submissions. Please try again later.', 'secureprolabs-guard'));
            return;
        }
    }
    
    public function check_registration_rate_limit($sanitized_user_login, $user_email, $errors) {
        $ip = $this->get_client_ip();
        
        if ($this->is_rate_limited($ip, 'registration')) {
            $this->logger->log_event('general_rate_limiting', 'blocked', 
                'Registration attempt blocked by the submission limit for IP: ' . $ip, $ip);
            
            $errors->add('rate_limit_exceeded', __('Too many registration attempts. Please try again later.', 'secureprolabs-guard'));
        }
    }
    
    /**
     * Whether this submission should be refused: an active lockout, or the
     * submission limit for the current window has been reached.
     */
    private function is_rate_limited($ip, $bucket) {
        if ($this->lockout_manager->is_locked_out($ip, $bucket)) {
            return true;
        }
        $limit = secureprolabs_guard_form_rate_limit();
        return $this->lockout_manager->form_limit_exceeded($ip, $bucket, $limit['max'], $limit['window'] * MINUTE_IN_SECONDS);
    }

    private function get_client_ip() {
        return secureprolabs_guard_client_ip();
    }
}
