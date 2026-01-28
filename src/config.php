<?php

/**
 * Configuration
 */

// Load .env file if it exists
$envFile = __DIR__ . '/../.env';
if (file_exists($envFile)) {
    $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        $line = trim($line);
        if (!$line || $line[0] === '#') continue;
        
        if (strpos($line, '=') !== false) {
            [$key, $value] = explode('=', $line, 2);
            $key = trim($key);
            $value = trim($value, " \t\n\r\0\x0B\"'");
            
            // Only set if not already set (Docker env vars take precedence)
            if (!getenv($key)) {
                putenv("$key=$value");
            }
        }
    }
}

// Config helper
function env(string $key, $default = null) {
    $value = getenv($key);
    if ($value === false) return $default;
    if ($value === 'true') return true;
    if ($value === 'false') return false;
    return $value;
}

$baseDir = dirname(__DIR__);

// Resolve relative whitelist paths
$whitelistFiles = env('WHITELIST_FILES', 'config/domains.txt');
if ($whitelistFiles[0] !== '/') {
    $whitelistFiles = $baseDir . '/' . $whitelistFiles;
}

return [
    'whitelist_files' => $whitelistFiles,
    'reload_interval' => (int) env('RELOAD_INTERVAL', 3600),
    'max_size_mb' => (int) env('MAX_SIZE_MB', 10),
    'timeout' => (int) env('TIMEOUT_SECONDS', 30),
    'cache_ttl' => (int) env('CACHE_TTL_SECONDS', 3600),
    'debug_mode' => (bool) env('DEBUG_MODE', false),
    'enable_logging' => (bool) env('ENABLE_LOGGING', false),
];
