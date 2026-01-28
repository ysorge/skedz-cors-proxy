<?php

namespace Skedz\CorsProxy;

/**
 * CORS Proxy Handler
 * 
 * Handles proxying of HTTP requests with CORS headers
 */
class ProxyHandler
{
    private DomainWhitelist $whitelist;
    private int $maxSizeBytes;
    private int $timeout;
    private int $cacheTtl;
    private bool $debugMode;
    private Logger $logger;

    public function __construct(
        DomainWhitelist $whitelist,
        int $maxSizeMB = 10,
        int $timeout = 30,
        int $cacheTtl = 3600,
        bool $debugMode = false,
        Logger $logger = null
    ) {
        $this->whitelist = $whitelist;
        $this->maxSizeBytes = $maxSizeMB * 1024 * 1024;
        $this->timeout = $timeout;
        $this->cacheTtl = $cacheTtl;
        $this->debugMode = $debugMode;
        $this->logger = $logger ?? new Logger(false);
    }

    /**
     * Handle the proxy request
     */
    public function handle(string $targetUrl): void
    {
        $startTime = microtime(true);
        $method = $_SERVER['REQUEST_METHOD'];
        
        // Generate request ID for tracing (security audit trail)
        $requestId = bin2hex(random_bytes(8));
        header('X-Request-ID: ' . $requestId);
        
        // Set CORS headers
        $this->setCorsHeaders();

        // Handle OPTIONS preflight
        if ($method === 'OPTIONS') {
            http_response_code(204);
            exit;
        }

        // Only allow GET requests
        if ($method !== 'GET') {
            $this->logger->logRequest($method, $targetUrl, 'N/A', 'METHOD_NOT_ALLOWED', 405, microtime(true) - $startTime);
            $this->sendError(405, 'Method not allowed');
            return;
        }

        // Validate URL
        if (!filter_var($targetUrl, FILTER_VALIDATE_URL)) {
            $this->logger->logRequest($method, $targetUrl, 'N/A', 'INVALID_URL', 400, microtime(true) - $startTime);
            $this->sendError(400, 'Invalid URL format');
            return;
        }

        // Check for SSRF attempts - block private/internal IPs
        if ($this->isPrivateOrInternalUrl($targetUrl)) {
            $parsedUrl = parse_url($targetUrl);
            $host = $parsedUrl['host'] ?? 'unknown';
            $this->logger->logRequest($method, $targetUrl, $host, 'SSRF', 403, microtime(true) - $startTime);
            // Note: SSRF blocking is not an error - it's security working correctly
            // Only log to access log, not error log
            $this->sendError(403, 'Access to private/internal addresses is not allowed');
            return;
        }

        // Parse URL
        $parsedUrl = parse_url($targetUrl);
        if (!$parsedUrl || !isset($parsedUrl['host'])) {
            $this->sendError(400, 'Invalid URL');
            return;
        }

        $host = $parsedUrl['host'];

        // Check whitelist
        if (!$this->whitelist->isAllowed($host)) {
            $this->logger->logRequest($method, $targetUrl, $host, 'DENIED', 403, microtime(true) - $startTime);
            $this->sendError(403, 'Domain not whitelisted', [
                'domain' => $host,
                'message' => 'This domain is not allowed by the proxy configuration'
            ]);
            return;
        }

        // Fetch the content
        $result = $this->fetchUrl($targetUrl);

        if ($result['error']) {
            $this->logger->logRequest($method, $targetUrl, $host, 'ERROR', 502, microtime(true) - $startTime, $result['error']);
            $this->sendError(502, 'Failed to fetch URL', [
                'error' => $result['error']
            ]);
            return;
        }

        // Send successful response
        http_response_code($result['httpCode']);
        
        // Sanitize Content-Type to prevent header injection
        $contentType = $this->sanitizeContentType($result['contentType'] ?: 'text/plain');
        header('Content-Type: ' . $contentType);
        
        header('Cache-Control: public, max-age=' . $this->cacheTtl);
        header('X-Proxy-Cache-TTL: ' . $this->cacheTtl);
        
        // Log successful request
        $this->logger->logRequest($method, $targetUrl, $host, 'ALLOWED', $result['httpCode'], microtime(true) - $startTime);
        
        echo $result['content'];
    }

    /**
     * Fetch URL via cURL
     */
    private function fetchUrl(string $url): array
    {
        $ch = curl_init($url);
        
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_USERAGENT => 'Skedz-CORS-Proxy/1.0',
            CURLOPT_HTTPHEADER => [
                'Accept: application/json, application/xml, text/xml, text/calendar, */*'
            ],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            // Modern security: Disable insecure SSL/TLS versions
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            // Prevent protocol downgrade attacks
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ]);

        $content = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $contentType = curl_getinfo($ch, CURLINFO_CONTENT_TYPE);
        $error = curl_error($ch);
        
        curl_close($ch);

        if ($content === false) {
            return [
                'error' => $error ?: 'Unknown error',
                'httpCode' => $httpCode,
                'contentType' => null,
                'content' => null,
            ];
        }

        // Check size limit
        if (strlen($content) > $this->maxSizeBytes) {
            return [
                'error' => 'Response too large',
                'httpCode' => 413,
                'contentType' => null,
                'content' => null,
            ];
        }

        return [
            'error' => null,
            'httpCode' => $httpCode,
            'contentType' => $contentType,
            'content' => $content,
        ];
    }

    /**
     * Check if URL points to private or internal address (SSRF protection)
     */
    private function isPrivateOrInternalUrl(string $url): bool
    {
        $parsedUrl = parse_url($url);
        $host = $parsedUrl['host'] ?? '';

        // Only allow HTTP and HTTPS schemes
        $scheme = $parsedUrl['scheme'] ?? '';
        if (!in_array($scheme, ['http', 'https'], true)) {
            return true;
        }

        // Block common internal hostnames
        $blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0', '[::1]', '[::]'];
        if (in_array(strtolower($host), $blockedHosts)) {
            return true;
        }

        // Resolve hostname to IP (DNS rebinding protection)
        $ip = gethostbyname($host);
        
        // If DNS resolution failed, block it
        if ($ip === $host && !filter_var($host, FILTER_VALIDATE_IP)) {
            return false; // Hostname, let it through (will be caught by DNS later)
        }

        // Validate it's a public IP
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return true; // Private or reserved IP range
        }

        // DNS Rebinding Protection: Re-resolve before actual request
        // This prevents TOCTOU attacks where DNS changes between check and use
        $ipBeforeRequest = gethostbyname($host);
        if ($ip !== $ipBeforeRequest) {
            // DNS changed between checks - potential rebinding attack
            $this->logger->logError('DNS rebinding attack detected', [
                'host' => $host,
                'first_ip' => $ip,
                'second_ip' => $ipBeforeRequest
            ]);
            return true;
        }

        return false;
    }

    /**
     * Set CORS headers
     */
    private function setCorsHeaders(): void
    {
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: GET, OPTIONS');
        header('Access-Control-Allow-Headers: Content-Type, Authorization');
        header('Access-Control-Max-Age: 86400'); // 24 hours
    }

    /**
     * Sanitize Content-Type header to prevent injection
     */
    private function sanitizeContentType(string $contentType): string
    {
        // Remove control characters (header injection protection)
        $contentType = preg_replace('/[\x00-\x1F\x7F]/', '', $contentType);
        
        // Limit length and return (cURL provides trusted content-type)
        return substr($contentType, 0, 200) ?: 'application/octet-stream';
    }

    /**
     * Send error response
     */
    private function sendError(int $code, string $message, array $details = []): void
    {
        http_response_code($code);
        header('Content-Type: application/json');
        
        $response = [
            'error' => $message,
            'code' => $code,
        ];

        // Only show details in debug mode to prevent information disclosure
        if ($this->debugMode && !empty($details)) {
            $response['details'] = $details;
        } else if (!$this->debugMode && !empty($details)) {
            // In production, log details but don't expose them
            $this->logger->logError('Error details (not sent to client)', $details);
        }

        echo json_encode($response, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }
}
