<?php
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Cloudflare's published edge ranges (https://www.cloudflare.com/ips/).
 * Filterable so site owners can update the list without a plugin release.
 */
function secureprolabs_guard_cloudflare_ranges() {
    $ranges = array(
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    );
    if (function_exists('apply_filters')) {
        $ranges = apply_filters('secureprolabs_guard_cloudflare_ip_ranges', $ranges);
    }
    return (array) $ranges;
}

function secureprolabs_guard_normalize_ip($address) {
    if (!is_string($address) || !filter_var($address, FILTER_VALIDATE_IP)) {
        return '';
    }

    return inet_ntop(inet_pton($address));
}

/**
 * Whether an entry is a valid IP address or IPv4/IPv6 CIDR range.
 */
function secureprolabs_guard_valid_ip_or_cidr($entry) {
    if (!is_string($entry) || $entry === '') {
        return false;
    }
    if (secureprolabs_guard_normalize_ip($entry) !== '') {
        return true;
    }
    $parts = explode('/', $entry, 2);
    if (count($parts) !== 2 || !preg_match('/\A[0-9]{1,3}\z/', $parts[1])) {
        return false;
    }
    $mask = (int) $parts[1];
    if (filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return $mask <= 32;
    }
    if (filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return $mask <= 128;
    }
    return false;
}

/**
 * Check whether an IP address falls inside an IPv4 or IPv6 CIDR range.
 */
function secureprolabs_guard_ip_in_cidr($ip, $cidr) {
    if (!secureprolabs_guard_valid_ip_or_cidr($cidr) || strpos($cidr, '/') === false) {
        return false;
    }
    list($subnet, $mask) = explode('/', $cidr, 2);
    $ip_bin = filter_var($ip, FILTER_VALIDATE_IP) ? inet_pton($ip) : false;
    $subnet_bin = inet_pton($subnet);
    if ($ip_bin === false || $subnet_bin === false || strlen($ip_bin) !== strlen($subnet_bin)) {
        return false;
    }

    $mask = (int) $mask;
    $full_bytes = intdiv($mask, 8);
    $remaining_bits = $mask % 8;
    if ($full_bytes > 0 && substr($ip_bin, 0, $full_bytes) !== substr($subnet_bin, 0, $full_bytes)) {
        return false;
    }
    if ($remaining_bits === 0) {
        return true;
    }
    $byte_mask = (0xff << (8 - $remaining_bits)) & 0xff;
    return (ord($ip_bin[$full_bytes]) & $byte_mask) === (ord($subnet_bin[$full_bytes]) & $byte_mask);
}

/**
 * Check whether an IP address matches any plain address or CIDR range in a list.
 */
function secureprolabs_guard_ip_matches($ip, $entries) {
    $ip = secureprolabs_guard_normalize_ip($ip);
    if ($ip === '') {
        return false;
    }
    foreach ((array) $entries as $entry) {
        if (!is_string($entry)) {
            continue;
        }
        $entry = trim($entry);
        if (strpos($entry, '/') !== false) {
            if (secureprolabs_guard_ip_in_cidr($ip, $entry)) {
                return true;
            }
        } elseif (secureprolabs_guard_normalize_ip($entry) === $ip) {
            return true;
        }
    }
    return false;
}

/**
 * Parse a newline separated list of IPs and CIDR ranges, keeping valid entries only.
 */
function secureprolabs_guard_parse_ip_list($value) {
    if (!is_string($value) || $value === '') {
        return array();
    }
    $valid = array();
    foreach (preg_split('/\r\n|\r|\n/', $value) as $entry) {
        $entry = trim($entry);
        if ($entry !== '' && secureprolabs_guard_valid_ip_or_cidr($entry)) {
            $valid[] = $entry;
        }
    }
    return $valid;
}

/**
 * Trusted reverse proxies from the settings screen and the legacy wp-config constant.
 */
function secureprolabs_guard_trusted_proxies() {
    $trusted = defined('SECUREPROLABS_GUARD_TRUSTED_PROXIES') ? (array) SECUREPROLABS_GUARD_TRUSTED_PROXIES : array();
    if (function_exists('get_option') && get_option('secureprolabs_guard_ip_source', 'remote_addr') === 'proxy') {
        $trusted = array_merge($trusted, secureprolabs_guard_parse_ip_list(get_option('secureprolabs_guard_trusted_proxies', '')));
    }
    return array_values(array_filter($trusted, 'secureprolabs_guard_valid_ip_or_cidr'));
}

function secureprolabs_guard_server_value($key) {
    return isset($_SERVER[$key]) && is_string($_SERVER[$key]) ? trim(sanitize_text_field(wp_unslash($_SERVER[$key]))) : '';
}

/**
 * The effective client IP address.
 *
 * REMOTE_ADDR is used unless the connection comes from Cloudflare (when that
 * mode is selected) or from a trusted proxy. Forwarding headers from any other
 * source are ignored, so visitors cannot spoof their address.
 */
function secureprolabs_guard_client_ip() {
    $peer = secureprolabs_guard_normalize_ip(secureprolabs_guard_server_value('REMOTE_ADDR'));
    if ($peer === '') {
        return '0.0.0.0';
    }

    $source = function_exists('get_option') ? get_option('secureprolabs_guard_ip_source', 'remote_addr') : 'remote_addr';
    if ($source === 'cloudflare' && secureprolabs_guard_ip_matches($peer, secureprolabs_guard_cloudflare_ranges())) {
        $visitor = secureprolabs_guard_normalize_ip(secureprolabs_guard_server_value('HTTP_CF_CONNECTING_IP'));
        if ($visitor !== '') {
            return $visitor;
        }
    }

    $trusted = secureprolabs_guard_trusted_proxies();
    $forwarded = secureprolabs_guard_server_value('HTTP_X_FORWARDED_FOR');
    if (!$trusted || !secureprolabs_guard_ip_matches($peer, $trusted) || $forwarded === '' || strlen($forwarded) > 4096) {
        return $peer;
    }

    foreach (array_reverse(explode(',', $forwarded)) as $entry) {
        $address = secureprolabs_guard_normalize_ip(trim($entry));
        if ($address === '') {
            return $peer;
        }
        if (!secureprolabs_guard_ip_matches($address, $trusted)) {
            return $address;
        }
    }

    return $peer;
}

/**
 * Values shown on the settings screen so site owners can check IP detection.
 */
function secureprolabs_guard_ip_diagnostics() {
    $remote = secureprolabs_guard_normalize_ip(secureprolabs_guard_server_value('REMOTE_ADDR'));
    $cf = secureprolabs_guard_server_value('HTTP_CF_CONNECTING_IP');
    $xff = secureprolabs_guard_server_value('HTTP_X_FORWARDED_FOR');
    $detected = secureprolabs_guard_client_ip();
    $from_cloudflare = $remote !== '' && secureprolabs_guard_ip_matches($remote, secureprolabs_guard_cloudflare_ranges());
    $cf_ip = secureprolabs_guard_normalize_ip($cf);
    $remote_is_private = $remote !== ''
        && !filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);

    return array(
        'remote_addr' => $remote,
        'cf_connecting_ip' => substr($cf, 0, 100),
        'x_forwarded_for' => substr($xff, 0, 300),
        'detected' => $detected,
        'from_cloudflare' => $from_cloudflare,
        // The detected address belongs to a proxy rather than the visitor.
        'needs_attention' => ($from_cloudflare && $detected === $remote)
            || ($cf_ip !== '' && $cf_ip !== $detected)
            || ($xff !== '' && $detected === $remote && $remote_is_private),
    );
}
