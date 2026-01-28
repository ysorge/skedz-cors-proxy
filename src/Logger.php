<?php

namespace Skedz\CorsProxy;

/**
 * Lightweight logger for high-performance request logging
 * 
 * Features:
 * - Direct file writing
 * - GDPR-compliant IP anonymization
 * - Automatic log rotation (daily, 30 days retention)
 * - Zero external dependencies
 */
class Logger
{
    private bool $enabled;
    private string $logDir;
    private string $accessLogFile;
    private string $errorLogFile;
    private int $maxLogFiles;
    
    public function __construct(bool $enabled = false, string $logDir = null)
    {
        $this->enabled = $enabled;
        $this->maxLogFiles = 30; // 30 days retention
        
        // Default log directory: logs/ in project root
        if ($logDir === null) {
            $logDir = dirname(__DIR__) . '/logs';
        }
        $this->logDir = $logDir;
        $this->accessLogFile = $logDir . '/access-' . date('Y-m-d') . '.log';
        $this->errorLogFile = $logDir . '/error-' . date('Y-m-d') . '.log';
        
        // Create log directory if it doesn't exist
        if ($enabled && !is_dir($logDir)) {
            @mkdir($logDir, 0755, true);
        }
        
        // Clean up old logs (runs once per day when first log is written)
        if ($enabled) {
            $this->rotateOldLogs();
        }
    }

    /**
     * Log a proxy request
     * 
     * @param string $method HTTP method (GET, OPTIONS)
     * @param string $targetUrl Requested URL
     * @param string $domain Extracted domain
     * @param string $status ALLOWED, DENIED, SSRF, ERROR
     * @param int $httpCode HTTP response code
     * @param float $duration Request duration in seconds
     * @param string|null $error Error message if any
     */
    public function logRequest(
        string $method,
        string $targetUrl,
        string $domain,
        string $status,
        int $httpCode,
        float $duration,
        ?string $error = null
    ): void {
        if (!$this->enabled) {
            return;
        }

        // Anonymize IP address (GDPR compliance)
        $anonymizedIp = $this->anonymizeIp($_SERVER['REMOTE_ADDR'] ?? 'unknown');
        
        // Request fingerprint for abuse detection (without exposing full UA)
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
        $fingerprint = substr(hash('sha256', $userAgent . ($_SERVER['HTTP_ACCEPT'] ?? '')), 0, 8);
        
        // Format: [TIMESTAMP] [IP] [FINGERPRINT] METHOD URL DOMAIN STATUS CODE DURATION ERROR
        $timestamp = date('Y-m-d H:i:s');
        $durationMs = round($duration * 1000, 2);
        
        $logLine = sprintf(
            "[%s] [%s] [%s] %s %s %s %s %d %sms",
            $timestamp,
            $anonymizedIp,
            $fingerprint,
            $method,
            $targetUrl,
            $domain,
            $status,
            $httpCode,
            $durationMs
        );

        if ($error !== null) {
            $logLine .= ' ERROR=' . str_replace(["\r", "\n"], ' ', $error);
        }
        
        $this->writeLog($logLine, 'access');
    }

    /**
     * Log an error (security events, system errors)
     * 
     * @param string $message Error message
     * @param array $context Additional context
     */
    public function logError(string $message, array $context = []): void
    {
        if (!$this->enabled) {
            return;
        }

        $timestamp = date('Y-m-d H:i:s');
        $anonymizedIp = $this->anonymizeIp($_SERVER['REMOTE_ADDR'] ?? 'unknown');
        $contextStr = !empty($context) ? ' ' . json_encode($context) : '';
        
        $logLine = "[{$timestamp}] [{$anonymizedIp}] {$message}{$contextStr}";
        $this->writeLog($logLine, 'error');
    }
    
    /**
     * Write log line to file
     * 
     * @param string $line Log line to write
     * @param string $type Log type: 'access' or 'error'
     */
    private function writeLog(string $line, string $type = 'access'): void
    {
        $logFile = $type === 'error' ? $this->errorLogFile : $this->accessLogFile;
        
        // Use file_put_contents with FILE_APPEND flag
        // LOCK_EX ensures atomic writes even with high concurrency
        @file_put_contents($logFile, $line . PHP_EOL, FILE_APPEND | LOCK_EX);
    }

    /**
     * Anonymize IP address
     * 
     * @param string $ip IP address to anonymize
     * @return string Anonymized IP
     */
    private function anonymizeIp(string $ip): string
    {
        // IPv4: mask last octet (192.168.1.xxx)
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return preg_replace('/\.\d+$/', '.xxx', $ip);
        }

        // IPv6: mask last 80 bits (2001:db8:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx)
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $parts = explode(':', $ip);
            if (count($parts) >= 3) {
                return implode(':', array_slice($parts, 0, 3)) . ':xxxx:xxxx:xxxx:xxxx:xxxx';
            }
        }

        return 'unknown';
    }
    
    /**
     * Rotate old log files (keep only last 30 days)
     * Called once per day when first log is written
     */
    private function rotateOldLogs(): void
    {
        // Rotate access logs
        $accessLogs = glob($this->logDir . '/access-*.log');
        if ($accessLogs) {
            sort($accessLogs);
            $filesToDelete = array_slice($accessLogs, 0, -$this->maxLogFiles);
            foreach ($filesToDelete as $file) {
                @unlink($file);
            }
        }
        
        // Rotate error logs
        $errorLogs = glob($this->logDir . '/error-*.log');
        if ($errorLogs) {
            sort($errorLogs);
            $filesToDelete = array_slice($errorLogs, 0, -$this->maxLogFiles);
            foreach ($filesToDelete as $file) {
                @unlink($file);
            }
        }
    }
}
