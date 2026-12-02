<?php
if (!defined('ABSPATH')) {
    exit;
}

class SecureProLabs_Guard_REST_API_Security {
    
    private $logger;
    
    public function __construct($logger) {
        $this->logger = $logger;
        $this->init_hooks();
    }
    
    private function init_hooks() {
        add_filter('rest_endpoints', array($this, 'protect_users_endpoint'));
        add_filter('rest_prepare_user', array($this, 'filter_user_data'), 10, 3);
    }
    
    public function protect_users_endpoint($endpoints) {
        if (!get_option('secureprolabs_guard_rest_api_security', true)) {
            return $endpoints;
        }

        foreach ($endpoints as $route => $handlers) {
            if ($route === '/wp/v2/users') {
                // Users collection: people who can list users or edit posts.
                // Editors and Authors keep the block editor's author picker.
                $can_view = static function () {
                    return current_user_can('list_users') || current_user_can('edit_posts');
                };
            } elseif (preg_match('#\A/wp/v2/users/\(\?P<id>#', $route)) {
                // Single user by ID: logged in users only. Anonymous requests
                // would otherwise reveal login names through the slug field.
                $can_view = static function () {
                    return is_user_logged_in();
                };
            } else {
                continue;
            }

            foreach ((array) $handlers as $key => $handler) {
                // Every handler is wrapped and the HTTP method is checked on the live request,
                // so the restriction does not depend on how 'methods' is stored (string, list or
                // the normalized method => true map) and cannot fail open.
                if (!is_array($handler) || !is_callable($handler['permission_callback'] ?? null)) {
                    continue;
                }

                $original = $handler['permission_callback'];
                $endpoints[$route][$key]['permission_callback'] = static function ($request) use ($original, $can_view) {
                    $allowed = call_user_func($original, $request);
                    if ($allowed === false || $allowed === null || is_wp_error($allowed)) {
                        return $allowed;
                    }

                    if (in_array($request->get_method(), array('GET', 'HEAD'), true) && !$can_view()) {
                        return new WP_Error(
                            'rest_user_cannot_view',
                            __('Sorry, you are not allowed to view users.', 'secureprolabs-guard'),
                            array('status' => rest_authorization_required_code())
                        );
                    }

                    return $allowed;
                };
            }
        }
        return $endpoints;
    }
    
    public function filter_user_data($response, $user, $request) {
        if (!get_option('secureprolabs_guard_rest_api_security', true) || is_wp_error($response)) {
            return $response;
        }
        
        // Remove sensitive data for users who cannot manage users
        if (!current_user_can('list_users')) {
            $data = $response->get_data();
            unset($data['email']);
            unset($data['url']);
            unset($data['capabilities']);
            unset($data['extra_capabilities']);
            $response->set_data($data);
        }
        
        return $response;
    }
}
