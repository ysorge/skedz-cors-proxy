#!/usr/bin/env php
<?php

/**
 * Whitelist Management CLI
 *
 * SSH-only management script for the domain whitelist.
 * This script refuses to run outside the PHP CLI SAPI, so it
 * can never be triggered via a web request even if it ends up
 * inside a publicly reachable directory.
 *
 * Usage:
 *   php bin/whitelist.php reload
 *   php bin/whitelist.php list
 *   php bin/whitelist.php check <url-or-host>
 */

// Hard guard: never allow execution through a web server.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Forbidden');
}

require_once __DIR__ . '/../src/DomainWhitelist.php';

use Skedz\CorsProxy\DomainWhitelist;

$baseDir = dirname(__DIR__);
$config = require $baseDir . '/src/config.php';

function printUsage(): void
{
    fwrite(STDOUT, <<<TXT
    Whitelist management CLI

    Usage:
      php bin/whitelist.php reload          Force-reload the whitelist file(s) and show domain count
      php bin/whitelist.php list            Show all currently loaded domain patterns
      php bin/whitelist.php check <url>     Check whether a URL or hostname matches the whitelist

    Examples:
      php bin/whitelist.php check https://fosdem.org/2026/schedule/xml
      php bin/whitelist.php check schedule.example.org

    TXT);
}

$command = $argv[1] ?? null;

if ($command === null || in_array($command, ['-h', '--help', 'help'], true)) {
    printUsage();
    exit($command === null ? 1 : 0);
}

// Force a reload every time (reloadInterval = 0 means "always reload on isAllowed()").
$whitelist = new DomainWhitelist($config['whitelist_files'], 0);

switch ($command) {
    case 'reload':
        $whitelist->reload();
        $count = $whitelist->count();
        fwrite(STDOUT, "Whitelist reloaded from: {$config['whitelist_files']}\n");
        fwrite(STDOUT, "Domains loaded: {$count}\n");
        break;

    case 'list':
        $domains = $whitelist->getDomains();
        if (empty($domains)) {
            fwrite(STDOUT, "No domains loaded (check {$config['whitelist_files']}).\n");
            break;
        }
        fwrite(STDOUT, "Loaded domain patterns (" . count($domains) . "):\n");
        foreach ($domains as $pattern) {
            fwrite(STDOUT, "  - {$pattern}\n");
        }
        break;

    case 'check':
        $target = $argv[2] ?? null;
        if (!$target) {
            fwrite(STDERR, "Error: missing URL or hostname argument.\n\n");
            printUsage();
            exit(1);
        }

        // Accept either a full URL or a bare hostname.
        $host = $target;
        if (str_contains($target, '://')) {
            $parsed = parse_url($target);
            $host = $parsed['host'] ?? null;
        }

        if (!$host) {
            fwrite(STDERR, "Error: could not determine hostname from '{$target}'.\n");
            exit(1);
        }

        $allowed = $whitelist->isAllowed($host);

        fwrite(STDOUT, "Host:    {$host}\n");
        fwrite(STDOUT, "Result:  " . ($allowed ? "ALLOWED" : "DENIED") . "\n");

        if ($allowed) {
            foreach ($whitelist->getDomains() as $pattern) {
                if (matchesPattern($host, $pattern)) {
                    fwrite(STDOUT, "Matched pattern: {$pattern}\n");
                    break;
                }
            }
        }

        exit($allowed ? 0 : 1);

    default:
        fwrite(STDERR, "Unknown command: {$command}\n\n");
        printUsage();
        exit(1);
}

/**
 * Mirror of DomainWhitelist's private matching logic, used only
 * to report which pattern matched (for readability in CLI output).
 */
function matchesPattern(string $host, string $pattern): bool
{
    if (str_starts_with($pattern, '*.')) {
        $domain = substr($pattern, 2);
        return $host === $domain || str_ends_with($host, '.' . $domain);
    }

    return $host === $pattern;
}
