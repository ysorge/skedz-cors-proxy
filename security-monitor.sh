#!/bin/bash
# Security Monitoring Script for Skedz CORS Proxy
# Analyzes logs for security incidents and abuse patterns
#
# Usage: ./security-monitor.sh [options]
# Options:
#   --alert-threshold N   Alert if more than N DENIED requests per IP (default: 50)
#   --days N              Analyze last N days (default: 1)

# Configuration
ALERT_THRESHOLD=${ALERT_THRESHOLD:-50}
DAYS=${DAYS:-1}
LOG_DIR="logs"

# Helper functions
print_header() {
    echo ""
    echo "$1"
    echo "--------------------------------------------------------------------------------"
}

print_section() {
    echo ""
    echo "$1:"
}

print_item() {
    echo "  $1"
}

print_subitem() {
    echo "    $1"
}

echo "================================================================================"
echo "                  SKEDZ CORS PROXY - SECURITY REPORT"
echo "================================================================================"
echo "  Period: Last $DAYS day(s)"
echo "  Generated: $(date '+%Y-%m-%d %H:%M:%S')"
echo "================================================================================"

# Find log files from last N days
ACCESS_LOG_FILES=$(find "$LOG_DIR" -name "access-*.log" -mtime -"$DAYS" 2>/dev/null || true)
ERROR_LOG_FILES=$(find "$LOG_DIR" -name "error-*.log" -mtime -"$DAYS" 2>/dev/null || true)

if [ -z "$ACCESS_LOG_FILES" ] && [ -z "$ERROR_LOG_FILES" ]; then
    echo ""
    echo "No log files found in $LOG_DIR"
    exit 0
fi

# Count basic statistics (|| true prevents grep -c exit code 1 on zero matches)
TOTAL_REQUESTS=$(grep -hc "" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
TOTAL_REQUESTS=${TOTAL_REQUESTS:-0}
ALLOWED_REQUESTS=$(grep -hc "ALLOWED" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
ALLOWED_REQUESTS=${ALLOWED_REQUESTS:-0}
DENIED_REQUESTS=$(grep -hc "DENIED" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
DENIED_REQUESTS=${DENIED_REQUESTS:-0}
SSRF_BLOCKED=$(grep -hc "SSRF" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
SSRF_BLOCKED=${SSRF_BLOCKED:-0}
METHOD_NOT_ALLOWED=$(grep -hc "METHOD_NOT_ALLOWED" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
METHOD_NOT_ALLOWED=${METHOD_NOT_ALLOWED:-0}
INVALID_URL=$(grep -hc "INVALID_URL" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
INVALID_URL=${INVALID_URL:-0}

print_header "OVERVIEW"
print_item "Total Requests:           $TOTAL_REQUESTS"
print_item "Successful (ALLOWED):     $ALLOWED_REQUESTS"
print_item "Denied (Domain):          $DENIED_REQUESTS"
print_item "Blocked (SSRF):           $SSRF_BLOCKED"
print_item "Invalid Method:           $METHOD_NOT_ALLOWED"
print_item "Invalid URL:              $INVALID_URL"

# SSRF Protection Statistics
print_header "SSRF PROTECTION"
if [ "$SSRF_BLOCKED" -gt 0 ]; then
    print_item "Status: ACTIVE - Blocked $SSRF_BLOCKED requests"
    print_section "Recent SSRF Attempts (Last 5)"
    grep -h "SSRF" $ACCESS_LOG_FILES 2>/dev/null | tail -5 | while IFS= read -r line; do
        print_subitem "$line"
    done
else
    print_item "Status: OK - No SSRF attempts detected"
fi

# DNS Rebinding Detection
print_header "DNS REBINDING PROTECTION"
REBIND_COUNT=0
if [ -n "$ERROR_LOG_FILES" ]; then
    REBIND_COUNT=$(grep -h "DNS rebinding" $ERROR_LOG_FILES 2>/dev/null | wc -l || true)
    REBIND_COUNT=${REBIND_COUNT:-0}
fi
if [ "$REBIND_COUNT" -gt 0 ]; then
    print_item "Status: ALERT - Detected $REBIND_COUNT DNS rebinding attacks"
    print_section "DNS Rebinding Attacks"
    grep -h "DNS rebinding" $ERROR_LOG_FILES 2>/dev/null | tail -5 | while IFS= read -r line; do
        print_subitem "$line"
    done
else
    print_item "Status: OK - No DNS rebinding attacks detected"
fi

# Top Denied IPs
print_header "DENIED REQUESTS BY IP"
DENIED_IPS=$(grep -h "DENIED" $ACCESS_LOG_FILES 2>/dev/null | awk '{print $3}' | tr -d '[]' | sort | uniq -c | sort -rn | head -10)
if [ -n "$DENIED_IPS" ]; then
    print_section "Top 10 IPs with Domain Whitelist Denials"
    echo "$DENIED_IPS" | while read count ip; do
        if [ ! -z "$count" ] && [ ! -z "$ip" ] && [ "$count" -gt "$ALERT_THRESHOLD" 2>/dev/null ]; then
            print_subitem "$count requests from $ip [ALERT - Exceeds threshold of $ALERT_THRESHOLD]"
        elif [ ! -z "$count" ] && [ ! -z "$ip" ]; then
            print_subitem "$count requests from $ip"
        fi
    done
else
    print_item "No denied requests found"
fi

# Error Rate Analysis
print_header "ERROR ANALYSIS"
ERRORS=$(grep -hc "ERROR=" $ACCESS_LOG_FILES 2>/dev/null | awk '{s+=$1} END {print s+0}' || true)
ERRORS=${ERRORS:-0}
if [ "$TOTAL_REQUESTS" -eq 0 ]; then
    ERROR_RATE="0.00"
else
    ERROR_RATE=$(awk -v errors="$ERRORS" -v total="$TOTAL_REQUESTS" 'BEGIN {printf "%.2f", (errors/total)*100}')
fi
print_item "Requests with Errors:     $ERRORS"
print_item "Error Rate:               $ERROR_RATE%"
if [ "$TOTAL_REQUESTS" -gt 0 ] && (( $(echo "$ERROR_RATE > 5" | bc -l 2>/dev/null || echo "0") )); then
    print_item "Status:                   WARNING - High error rate (>5%)"
    print_item "Recommendation:           Check upstream server availability"
else
    print_item "Status:                   OK"
fi

# Top Requested Domains
print_header "TOP REQUESTED DOMAINS"
TOP_DOMAINS=$(grep -h "ALLOWED" $ACCESS_LOG_FILES 2>/dev/null | awk '{print $6}' | sort | uniq -c | sort -rn | head -10)
if [ -n "$TOP_DOMAINS" ]; then
    print_section "Top 10 Successfully Proxied Domains"
    echo "$TOP_DOMAINS" | while read count domain; do
        print_subitem "$count requests to $domain"
    done
else
    print_item "No successful requests found"
fi

# Request Fingerprint Analysis
print_header "ABUSE DETECTION"
FINGERPRINTS=$(grep -h "DENIED\|SSRF" $ACCESS_LOG_FILES 2>/dev/null | awk '{print $3}' | grep -E '^\[[a-f0-9]{8}\]$' | tr -d '[]' | sort | uniq -c | sort -rn | head -10)
if [ -n "$FINGERPRINTS" ]; then
    print_section "Top 10 Request Fingerprints (Blocked Requests)"
    echo "$FINGERPRINTS" | while read count fp; do
        if [ ! -z "$count" ] && [ ! -z "$fp" ]; then
            if [ "$count" -gt 100 ]; then
                print_subitem "$count requests with fingerprint $fp [POSSIBLE BOT]"
            else
                print_subitem "$count requests with fingerprint $fp"
            fi
        fi
    done
else
    print_item "No blocked requests to analyze"
fi

# Performance Analysis
print_header "PERFORMANCE"
SLOW_COUNT=$(grep -h "ALLOWED" $ACCESS_LOG_FILES 2>/dev/null | awk '{if ($NF ~ /ms$/) {gsub(/ms$/, "", $NF); if ($NF > 5000) print}}' | wc -l || true)
SLOW_COUNT=${SLOW_COUNT:-0}
print_item "Slow Requests (>5s):      $SLOW_COUNT"
if [ "$SLOW_COUNT" -gt 0 ]; then
    print_section "Slowest Requests (Top 5)"
    grep -h "ALLOWED" $ACCESS_LOG_FILES 2>/dev/null | awk '{if ($NF ~ /ms$/) {gsub(/ms$/, "", $NF); if ($NF > 1000) print}}' | sort -t' ' -k9 -rn | head -5 | while IFS= read -r line; do
        print_subitem "$line"
    done
fi

# Recommendations
print_header "RECOMMENDATIONS"
ISSUES=0

if [ "$SSRF_BLOCKED" -gt 0 ]; then
    print_item "- Review SSRF attempts and verify firewall rules"
    ISSUES=$((ISSUES + 1))
fi

if [ "$REBIND_COUNT" -gt 0 ]; then
    print_item "- CRITICAL: DNS rebinding attacks detected - investigate immediately"
    ISSUES=$((ISSUES + 1))
fi

if [ "$TOTAL_REQUESTS" -gt 0 ] && (( $(echo "$ERROR_RATE > 5" | bc -l 2>/dev/null || echo "0") )); then
    print_item "- High error rate detected - check upstream server availability"
    ISSUES=$((ISSUES + 1))
fi

HIGH_DENIED=$(grep -h "DENIED" $ACCESS_LOG_FILES 2>/dev/null | awk '{print $3}' | tr -d '[]' | sort | uniq -c | awk -v thresh="$ALERT_THRESHOLD" '$1 > thresh {print $2}' || true)
if [ -n "$HIGH_DENIED" ]; then
    print_item "- Consider blocking these IPs (exceeded $ALERT_THRESHOLD denials):"
    echo "$HIGH_DENIED" | while read ip; do
        print_subitem "$ip"
    done
    ISSUES=$((ISSUES + 1))
fi

if [ "$SLOW_COUNT" -gt 10 ]; then
    print_item "- Many slow requests detected - consider caching or CDN"
    ISSUES=$((ISSUES + 1))
fi

if [ "$ISSUES" -eq 0 ]; then
    print_item "No issues detected - system operating normally"
fi

echo ""
