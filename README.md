# Skedz CORS Proxy

A simple CORS proxy with domain whitelist support.

## Quick Start

### 1. Clone & Configure

```bash
git clone https://github.com/ysorge/skedz-cors-proxy.git
cd skedz-cors-proxy
cp .env.example .env
cp config/domains.example.txt config/domains.txt
```

Edit `config/domains.txt` and add your allowed domains:

```txt
# Your conference domains (one per line)
fosdem.org
*.pretalx.com
events.ccc.de
```

### 2. Deploy

#### Standard PHP Hosting

Upload the entire folder to your webserver. Point your domain's document root to the `public/` directory.

```
DocumentRoot /var/www/html/skedz-cors-proxy/public
```

#### Docker

```bash
docker-compose up -d
```

Access at `http://localhost:8080`

### 3. Use

```
https://your-proxy.com/https://fosdem.org/2026/schedule/xml
```

Or in your JavaScript:

```javascript
const targetUrl = 'https://fosdem.org/2026/schedule/xml'
const proxiedUrl = `https://your-proxy.com/${targetUrl}`

const response = await fetch(proxiedUrl)
const data = await response.text()
```

## Configuration

### Environment Variables (`.env`)

```env
# Whitelist configuration
WHITELIST_FILES=config/domains.txt
RELOAD_INTERVAL=3600

# Request limits
MAX_SIZE_MB=10
TIMEOUT_SECONDS=30
CACHE_TTL_SECONDS=3600

# Logging (see LOGGING.md for setup)
ENABLE_LOGGING=false

# Debug mode (shows detailed errors and health info)
DEBUG_MODE=false
```

### Domain Whitelist (`config/domains.txt`)

The whitelist uses simple line-based configuration. One domain per line, with support for wildcards and comments.

**Format:**
- `.txt` extension (simple and readable)
- One domain per line
- `#` for comments
- `*` for wildcard matching

**Example:**
```txt
# Conference platforms
*.pretalx.com
pretalx.com

# FOSDEM
fosdem.org
*.fosdem.org

# CCC Events
events.ccc.de
api.events.ccc.de
*.c3voc.de
```

**Wildcard Examples:**
- `*.pretalx.com` matches `cfp.pretalx.com`, `pycon.pretalx.com`, etc.
- `fosdem.org` matches only exactly `fosdem.org`

**Best Practice:**
- Use `domains.example.txt` as a template (committed to git)
- Create `domains.txt` from the template (gitignored)
- Add your domains directly to `domains.txt`
- Whitelist auto-reloads every hour (configurable via `RELOAD_INTERVAL`)


## Docker Support

### Using docker-compose

```bash
docker-compose up -d
```

### Using Docker directly

```bash
docker build -t skedz-cors-proxy .
docker run -p 8080:80 \
  -v $(pwd)/config:/var/www/html/config \
  -e WHITELIST_FILES=config/domains.txt \
  skedz-cors-proxy
```

### Environment Variables in Docker

```bash
docker run -p 8080:80 \
  -e WHITELIST_FILES=config/domains.txt \
  -e MAX_SIZE_MB=20 \
  -e TIMEOUT_SECONDS=60 \
  skedz-cors-proxy
```

## Development

### Requirements

- PHP 8.0 or higher
- Apache with mod_rewrite (or NGINX)
- cURL extension

### Running Locally

```bash
php -S localhost:8000 -t public
```

Access at `http://localhost:8000`

### Testing

```bash
# Test a proxied request
curl "http://localhost:8000/https://fosdem.org/2026/schedule/xml"

# Check health endpoint
curl "http://localhost:8000/health"
```

## Monitoring & Logging

### Health Check Endpoint

```bash
GET /health
```

Response (with `DEBUG_MODE=true`):
```json
{
  "status": "ok",
  "version": "1.0.0",
  "domains_loaded": 42,
  "php_version": "8.2.0"
}
```

Response (with `DEBUG_MODE=false` in production):
```json
{
  "status": "ok"
}
```

### Request Logging

The proxy supports logging.

**Quick Start:**
```env
# 1. Enable in .env
ENABLE_LOGGING=true
```

```bash
# 2. Restart
docker-compose restart

# 3. View logs
tail -f logs/access-$(date +%Y-%m-%d).log
```

## Contributing

Pull requests are welcome! Please open an issue first to discuss what you would like to change. 

## License

GNU Affero General Public License v3.0 (AGPL-3.0).
See [LICENSE](LICENSE) for details.

## Author

The Skedz CORS Proxy was created by Yves Sorge for FOSDEM 2026.