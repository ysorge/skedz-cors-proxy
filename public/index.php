<?php

/**
 * Main Entry Point
 * 
 * This proxy allows whitelisted domains to be accessed via CORS
 */

// Set PHP runtime limits (fallback if .htaccess/nginx.conf doesn't work)
ini_set('max_execution_time', '30');
ini_set('memory_limit', '128M');
ini_set('post_max_size', '10M');
ini_set('upload_max_filesize', '10M');
ini_set('expose_php', 'Off');  // Hide PHP version

require_once __DIR__ . '/../src/DomainWhitelist.php';
require_once __DIR__ . '/../src/ProxyHandler.php';
require_once __DIR__ . '/../src/Logger.php';

use Skedz\CorsProxy\DomainWhitelist;
use Skedz\CorsProxy\ProxyHandler;
use Skedz\CorsProxy\Logger;

// Load configuration
$config = require __DIR__ . '/../src/config.php';

// Health check endpoint
if ($_SERVER['REQUEST_URI'] === '/health' || $_SERVER['REQUEST_URI'] === '/health/') {
    header('Content-Type: application/json');
    
    $response = ['status' => 'ok'];
    
    // Only expose internals in debug mode
    if ($config['debug_mode']) {
        $whitelist = new DomainWhitelist($config['whitelist_files'], 0);
        $response['version'] = '1.0.0';
        $response['domains_loaded'] = $whitelist->count();
        $response['php_version'] = PHP_VERSION;
    }
    
    echo json_encode($response, JSON_PRETTY_PRINT);
    exit;
}

// Get target URL from path
$path = $_SERVER['REQUEST_URI'];
$targetUrl = preg_replace('#^/+#', '', $path);

// Validate URL before decoding to prevent double-encoding bypass
if (empty($targetUrl) || !str_starts_with($targetUrl, 'http')) {
    header('Content-Type: application/json');
    http_response_code(400);
    echo json_encode([
        'error' => 'Usage: /' . 'https://example.org/schedule.json',
        'example' => $_SERVER['HTTP_HOST'] . '/https://fosdem.org/2026/schedule/xml',
    ], JSON_PRETTY_PRINT);
    exit;
}

// Only decode once to prevent double-encoding bypass
$targetUrl = rawurldecode($targetUrl);

// Re-validate after decoding
if (!str_starts_with($targetUrl, 'http://') && !str_starts_with($targetUrl, 'https://')) {
    header('Content-Type: application/json');
    http_response_code(400);
    echo json_encode(['error' => 'Invalid URL protocol'], JSON_PRETTY_PRINT);
    exit;
}

// Initialize components
$whitelist = new DomainWhitelist(
    $config['whitelist_files'],
    $config['reload_interval']
);
$logger = new Logger($config['enable_logging']);
$proxy = new ProxyHandler(
    $whitelist,
    $config['max_size_mb'],
    $config['timeout'],
    $config['cache_ttl'],
    $config['debug_mode'],
    $logger
);

// Handle the request
$proxy->handle($targetUrl);
