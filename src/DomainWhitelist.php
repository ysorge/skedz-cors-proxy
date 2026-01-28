<?php

namespace Skedz\CorsProxy;

/**
 * Domain Whitelist Handler
 * 
 * Manages domain whitelist with wildcard support and auto-reload
 */
class DomainWhitelist
{
    private array $domains = [];
    private string $file;
    private int $reloadInterval;
    private int $lastLoad = 0;

    public function __construct(string $file, int $reloadInterval = 3600)
    {
        $this->file = $file;
        $this->reloadInterval = $reloadInterval;
        $this->reload();
    }

    /**
     * Check if a host is allowed based on whitelist
     */
    public function isAllowed(string $host): bool
    {
        // Auto-reload if interval expired
        if ($this->reloadInterval > 0 && (time() - $this->lastLoad) >= $this->reloadInterval) {
            $this->reload();
        }

        foreach ($this->domains as $pattern) {
            if ($this->matches($host, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get number of loaded domains
     */
    public function count(): int
    {
        return count($this->domains);
    }

    /**
     * Force reload of whitelist file
     */
    public function reload(): void
    {
        $this->domains = [];

        if (!file_exists($this->file)) {
            return;
        }

        $lines = file($this->file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!$lines) {
            return;
        }

        foreach ($lines as $line) {
            $line = trim($line);
            
            // Skip empty lines and comments
            if (!$line || $line[0] === '#') {
                continue;
            }

            // Validate domain pattern to prevent ReDoS
            if ($this->isValidDomainPattern($line)) {
                $this->domains[] = $line;
            }
        }

        $this->lastLoad = time();
    }

    /**
     * Check if host matches a pattern (with wildcard support)
     */
    private function matches(string $host, string $pattern): bool
    {
        // Wildcard pattern: *.example.org
        if (str_starts_with($pattern, '*.')) {
            $domain = substr($pattern, 2);
            return $host === $domain || str_ends_with($host, '.' . $domain);
        }

        // Exact match
        return $host === $pattern;
    }

    /**
     * Validate domain pattern (prevent ReDoS and invalid patterns)
     */
    private function isValidDomainPattern(string $pattern): bool
    {
        // Max length check
        if (strlen($pattern) > 253) {
            return false;
        }

        // Check for valid characters and structure
        // Allow: letters, numbers, dots, hyphens, and wildcard at start
        if (!preg_match('/^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i', $pattern)) {
            return false;
        }

        // Prevent multiple wildcards
        if (substr_count($pattern, '*') > 1) {
            return false;
        }

        // Wildcard must be at the beginning only
        if (strpos($pattern, '*') !== false && !str_starts_with($pattern, '*.')) {
            return false;
        }

        return true;
    }

    /**
     * Get all loaded domains (for debugging)
     */
    public function getDomains(): array
    {
        return $this->domains;
    }
}
