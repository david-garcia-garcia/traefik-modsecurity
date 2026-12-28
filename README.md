> [!IMPORTANT]
>
> # 🚚 This project has moved
>
> **Traefik ModSecurity Plugin is now part of [crowdsec-bouncer-traefik-plugin](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin).** Development continues there. Use that plugin for new setups, and plan to move existing ones.
>
> ### ➡️ [Go to the new project](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin) · [ModSecurity guide](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/modsecurity/) · [Full setup](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/setup/)
>
> **What you gain by moving**
>
> - **One middleware instead of several.** OWASP CRS, CrowdSec decisions, CrowdSec AppSec, captcha and a rate limit shared through Redis run in one plugin, in a fixed order. A request that an earlier check blocks never reaches the CRS sidecar.
> - **CrowdSec is optional.** The ModSecurity check also works on its own, without LAPI or AppSec.
> - **Three CRS sidecars.** Apache (ModSecurity v2), nginx (ModSecurity v3) and Coraza, each with a runnable example and a [comparison under load](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/waf-comparison/).
> - **Finer control per router.** Routers can share one sidecar connection, and each one chooses what happens when the sidecar is down: let the request through, ban, or show a captcha.
> - **More flexible exceptions.** Skip the sidecar by path, host, method, header or cookie, not only by method and path.
> - **From detection to ban.** The guide covers feeding the sidecar log to CrowdSec, so an IP that keeps attacking is banned before it reaches the WAF.
>
> **Before you switch**
>
> - ModSecurity support starts in the `v1.10.0` series, which is in beta at the time of writing. The stable `v1.9.7` does not include it. Check the [releases](https://github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/releases).
> - It is not a drop-in replacement: the settings have other names and defaults (for example, `modSecurityUrl` is now `modsecUrl`). See the [configuration reference](https://david-garcia-garcia.github.io/crowdsec-bouncer-traefik-plugin/configuration/).

# 🛡️ Traefik ModSecurity Plugin

[![Build Status](https://github.com/david-garcia-garcia/traefik-modsecurity/actions/workflows/build.yml/badge.svg)](https://github.com/david-garcia-garcia/traefik-modsecurity/actions/workflows/build.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/david-garcia-garcia/traefik-modsecurity)](https://goreportcard.com/report/github.com/david-garcia-garcia/traefik-modsecurity)
[![Go Version](https://img.shields.io/github/go-mod/go-version/david-garcia-garcia/traefik-modsecurity)](https://img.shields.io/github/go-mod/go-version/david-garcia-garcia/traefik-modsecurity)
[![Latest Release](https://img.shields.io/github/v/release/david-garcia-garcia/traefik-modsecurity?sort=semver)](https://github.com/david-garcia-garcia/traefik-modsecurity/releases/latest)
[![License](https://img.shields.io/badge/license-Apache%202.0-brightgreen.svg)](LICENSE)

A Traefik plugin that integrates with [OWASP ModSecurity Core Rule Set (CRS)](https://github.com/coreruleset/coreruleset) to provide Web Application Firewall (WAF) protection for your applications.

[Traefik ModSecurity Plugin](#-traefik-modsecurity-plugin)

- [Demo](#demo)
- [Usage (docker-compose.yml)](#usage-docker-composeyml)
- [Architecture](#architecture)
- [How it works](#how-it-works)
- [Trust this middleware (client IP in WAF logs)](#trust-this-middleware-client-ip-in-waf-logs)
- [Testing](#-testing)
- [Configuration](#️-configuration)
- [Local development](#local-development-docker-composelocalyml)

## Demo

Demo with WAF intercepting relative access in query param.

![Demo](./img/waf.gif)

## Usage (docker-compose.yml)

See [docker-compose.yml](docker-compose.yml)

1. docker-compose up
2. Go to http://localhost/website, the request is received without warnings
3. Go to http://localhost/website?test=../etc, the request is intercepted and returned with 403 Forbidden by
   owasp/modsecurity
4. You can you bypass the WAF and check attacks at http://localhost/bypass?test=../etc

## Architecture

Every request goes through Traefik. This plugin sends a **copy** to the WAF. If the WAF allows it, Traefik forwards the original request to **your** application. If the WAF blocks it, the client gets that block and your app is never called.

The `whoami` containers in the demo are only sample websites. Swap them for your real services. The WAF container is inspect-only: after CRS request phases it answers HTTP 200. It does **not** reverse-proxy to a second site.

```mermaid
flowchart LR
  Client --> Traefik
  Traefik -->|"copy"| WAF[WAF]
  Traefik -->|"if allowed"| App[Your application]
```

| Box | What it is |
| --- | --- |
| Traefik | Reverse proxy. Runs this plugin. |
| WAF | ModSecurity CRS container. Looks at the copy and says allow or block. |
| Your application | The real site or API. Demo uses `whoami` as a placeholder. |

### What to expect (speed)

Treat these as a ballpark, not a promise. CRS sidecar throughput after ModSecurity (HTTP 200 allow):

| Setup | GET | POST |
| --- | --- | --- |
| Apache | ~5200 req/s (10 ms) | ~1350 req/s (37 ms) |
| nginx | ~3600 req/s (14 ms) | ~2550 req/s (20 ms) |

## How it works

The plugin classifies the sidecar HTTP status (see [Architecture](#architecture) for the service layout):

- **2xx** — allow: write `ok` on `modSecurityStatusRequestHeader` when that name is set, then forward the request to the real service.
- **3xx / 4xx** — security block: copy the sidecar response to the client, omitting hop-by-hop headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, `Proxy-*`, `Te`, `Trailer`) and `Server`. The body is whatever page ModSecurity produced — operators who customize that page or enable verbose reporting should treat it as client-visible. When `modSecurityStatusRequestHeader` is set, write `blocked`.
- **5xx** — WAF failure, not a block: set `modSecurityStatusRequestHeader` to `error` when configured, count a health-tracker failure when backoff is enabled, then fail-open to `next` unless `failMode: close` (empty HTTP 502, no `next`). The sidecar 5xx body is not forwarded.

## Trust this middleware (client IP in WAF logs)

Copying headers is not enough for ModSecurity to treat the visitor as the client. `REMOTE_ADDR` (audit logs, error logs, IP collections, and any IPS that parses those logs) stays the **Traefik-to-sidecar TCP hop** until CRS is told to trust Traefik.

What this plugin sends to `modSecurityUrl`:

- Sets the sidecar request `Host` to the incoming `Host`.
- Copies Traefik’s headers as-is, including `X-Real-Ip` when Traefik already set it, and leftover `X-Forwarded-For` only if Traefik left one.
- Does **not** append `RemoteAddr` to `X-Forwarded-For`.
- Does **not** set `X-Real-IP`.

Traefik’s entrypoint `forwardedheaders` is the source of truth (`X-Real-Ip`; leftover XFF only if the peer is trusted). CRS / ModSecurity does **not** read those headers as `REMOTE_ADDR` on its own.

### Apache CRS (demo compose)

Use [docker-compose.yml](docker-compose.yml) as the reference. The `waf` service sets:

```yaml
REMOTEIP_HEADER: X-Real-IP
REMOTEIP_INT_PROXY: 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
```

`REMOTEIP_INT_PROXY` must include the network Traefik uses to reach the sidecar (Docker bridge is usually `172.16.0.0/12`). The image default `10.1.0.0/16` does not. Do **not** set `0.0.0.0/0`.

The shipped `4.3.0-apache-alpine-202406090906` pin hardcodes `RemoteIPHeader X-Forwarded-For`, so `REMOTEIP_HEADER` alone does nothing. Compose also mounts [crs-apache/httpd-vhosts.drain.conf](crs-apache/httpd-vhosts.drain.conf) (inspect-only 200 after CRS, `RemoteIPHeader X-Real-IP`).

### nginx CRS (test compose is the reference)

Use [docker-compose.test.nginx.yml](docker-compose.test.nginx.yml). The official image maps:

```yaml
REAL_IP_HEADER: X-Real-IP
SET_REAL_IP_FROM: 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
REAL_IP_RECURSIVE: on
```

Those become `real_ip_header X-Real-IP` and `set_real_ip_from` for the Traefik net. `SET_REAL_IP_FROM` is comma-separated. Do **not** set `0.0.0.0/0`.

The shipped `4.3.0-nginx-alpine-202406090906` pin applies those env vars only inside `location /`, which is too late for ModSecurity. Compose also mounts [crs-nginx/realip.conf](crs-nginx/realip.conf) at http level. After CRS, [crs-nginx/drain-origin.conf](crs-nginx/drain-origin.conf) listens on `unix:/tmp/modsecurity/crs-drain.sock` and [crs-nginx/proxy_backend.drain.conf.template](crs-nginx/proxy_backend.drain.conf.template) `proxy_pass`es that socket so `If-None-Match` cannot 304 the tiny 200. Do not put `return` on CRS `location /` (that skips request-body inspection). The nginx user cannot write `/var/log`; the test compose sets `MODSEC_AUDIT_LOG=/tmp/modsecurity/modsec_audit.log`.

Operators who set Traefik `forwardedHeaders.trustedIPs` and want leftover XFF as `REMOTE_ADDR` configure that on CRS themselves (`REMOTEIP_HEADER=X-Forwarded-For` or `REAL_IP_HEADER=X-Forwarded-For`).

Without this, every deny is attributed to the Traefik container IP. An IPS that blocks from the WAF log then bans Traefik, not the attacker.

## Testing

### Integration Tests

Run the complete test suite against real Docker services:

```bash
# Apache CRS (default stack)
./Test-Integration.ps1

# nginx CRS
./Test-Integration.ps1 -Stack nginx-drain

# Both stacks
./Test-Integration.ps1 -AllStacks

# Keep services running for debugging
./Test-Integration.ps1 -SkipDockerCleanup
```

**Prerequisites:** Docker, Docker Compose, PowerShell 7+

### Unit Tests

```bash
# Run unit tests
go test -v

# Run with coverage
go test -v -cover
```

### Performance Benchmarks

```bash
# Local benchmarks
go test -bench=. -benchmem

# Integration performance testing
docker compose -f docker-compose.test.yml up -d
go test -bench=BenchmarkProtectedEndpoint -benchmem
```

## ⚙️ Configuration

```yaml
http:
  middlewares:
    waf-middleware:
      plugin:
        modsecurity:
          #-------------------------------
          # Basic Configuration
          #-------------------------------
          modSecurityUrl: "http://modsecurity:80"
          # REQUIRED: URL of the ModSecurity container
          # This is the endpoint where the plugin will forward requests for security analysis
          # Examples:
          # - "http://modsecurity:80" (Docker service name)
          # - "http://localhost:8080" (Local development)
          # - "https://waf.example.com" (External service)
          
          logLevel: info
          # OPTIONAL: Plugin-owned log level (Traefik --log.level does not reach this middleware)
          # Default: info
          # Accepted: debug, info, warn, error
          # error: cannot read body, cannot reach ModSecurity
          # warn: health trip (expected backoff)
          # info: health backoff expiry (default; production-quiet)
          # debug: also reclaim_put / reclaim_bind / reclaim_dispose
          # Invalid values fail plugin construction
          
          timeoutMillis: 2000
          # OPTIONAL: Timeout in milliseconds for ModSecurity requests
          # Default: 2000ms (2 seconds)
          # This controls how long the plugin waits for ModSecurity to respond
          # Increase for slow ModSecurity instances or large payloads
          # Set to 0 for no timeout (not recommended in production)
          
          failMode: open
          # OPTIONAL: When ModSecurity cannot inspect the request
          # Default: open (fail-open: call next / the backend)
          # close: fail-close with empty HTTP 502; do not call next
          # Allowed values: open, close (case-insensitive). Other values fail plugin construction
          # Applies to sidecar transport errors (not inbound cancel), sidecar 5xx,
          # and the already-unhealthy skip after WAF backoff trips
          # Existing deploys that omit this field stay fail-open

          unhealthyWafBackOffPeriodSecs: 30
          # OPTIONAL: Backoff period in seconds when ModSecurity is unavailable
          # Default: 0 (gate unused; each WAF failure still follows failMode)
          # When ModSecurity is down, this plugin fail-opens the current request unless failMode is close
          # Set to 30+ so later requests skip the sidecar for that backoff after threshold
          # After cooldown the next request is one probe; other in-flight requests stay skipped
          # Set to 0 to disable unhealthy skip of later requests (each failure still follows failMode)
          # Omitted unhealthyWafFailureThreshold defaults to 5 (one error does not trip)
          # Omitted unhealthyWafFailureWindowSecs defaults to 10 (kept for reclaim hash; unused by the gate)
          # Omitted unhealthyWafFailureRatio uses the packaged 0.30 credit refill
          # Omitted unhealthyWafMaxBackOffPeriodSecs equals unhealthyWafBackOffPeriodSecs (fixed cooldown)
          # Set unhealthyWafFailureThreshold: 1 to trip on the first sidecar error
          
          modSecurityStatusRequestHeader: "X-Waf-Status"
          # OPTIONAL: Header name to add to requests for logging purposes
          # Default: empty (no header added)
          # This header is added to the REQUEST (not response) for Traefik access logs
          # Header values (coarse WAF status for access logs; not HTTP status codes):
          # - "ok" when the sidecar allows the request
          # - "blocked" when the sidecar returns 3xx/4xx, or this plugin rejects an oversize body
          # - "error" when the sidecar is unreachable, returns 5xx, or the sidecar request cannot be built
          # - "unhealthy" when ModSecurity is down and backoff is already tripped
          # - "bypassrule" when a bypassRules entry matched (sidecar was not called)
          # Configure Traefik access logs to capture this header:
          # accesslog.fields.headers.names.X-Waf-Status=keep

          bypassRules: []
          # OPTIONAL: Skip the sidecar for matching method+path patterns (no body buffer, no WAF hop)
          # Default: empty (inspect every request, subject to already-unhealthy backoff)
          # Each entry:
          #   method: HTTP method (case-insensitive). Empty = any method
          #   pathRegexp: Go RE2 regexp, unanchored MatchString against req.URL.Path
          #     (percent-decoded, not slash-normalized; not the query). Empty = any path
          # Both set: both must match. `health` matches `/unhealthy`; `/health` matches
          # `/healthz` and `/index.php/health`. Write `^/health$` for an exact path,
          # `^/admin/` for a prefix. The plugin does not insert those anchors.
          # Invalid pathRegexp fails plugin construction.
          # Example:
          # bypassRules:
          #   - method: GET
          #     pathRegexp: ^/admin/
          #   - pathRegexp: ^/healthz$
          # When modSecurityStatusRequestHeader is set, matching requests get "bypassrule"
          # WebSocket handshake GETs are inspected like any other GET. After a sidecar allow,
          # Traefik tunnels frames; this plugin does not see them. If CRS false-positives a
          # real WebSocket path, add a bypassRules entry (or omit this middleware on that router).
          
          #-------------------------------
          # Advanced Transport Configuration
          #-------------------------------
          # These parameters fine-tune HTTP client behavior for high-load scenarios
          # Leave at defaults unless you're experiencing performance issues
          
          maxConnsPerHost: 100
          # OPTIONAL: Maximum concurrent connections per ModSecurity host
          # Default: 0 (unlimited connections)
          # Controls connection pool size to prevent overwhelming ModSecurity
          # Recommended: 50-200 for most environments
          # Set to 0 for unlimited (original behavior)
          
          maxIdleConnsPerHost: 10
          # OPTIONAL: Maximum idle connections to keep per ModSecurity host
          # Default: 0 (unlimited idle connections)
          # Idle connections are kept alive for reuse, reducing connection overhead
          # Recommended: 5-20 for most environments
          # Set to 0 for unlimited (original behavior)
          
          responseHeaderTimeoutMillis: 5000
          # OPTIONAL: Timeout for waiting for response headers from ModSecurity
          # Default: 0 (no timeout)
          # This is different from timeoutMillis - it only waits for headers, not full response
          # Useful for detecting slow ModSecurity instances quickly
          # Set to 0 to disable (original behavior)
          
          expectContinueTimeoutMillis: 1000
          # OPTIONAL: Timeout for Expect: 100-continue handshake
          # Default: 1000ms (1 second)
          # Used when sending large payloads - ModSecurity can reject before full upload
          # Increase for very large files or slow networks
          # This is the only parameter that has a non-zero default
          
          maxBodySizeBytes: 5242880
          # OPTIONAL: Maximum request body size in bytes
          # Default: 5242880 (5 MB)
          # Security feature to prevent DoS attacks via large request bodies
          # Requests exceeding this limit will return HTTP 413 Request Entity Too Large
          # Set to 0 for unlimited (not recommended in production)
          # Common values:
          # - 1048576 (1 MB) for APIs
          # - 5242880 (5 MB) for general use
          # - 10485760 (10 MB) for file uploads
          # - 52428800 (50 MB) for large file processing
          
          denyVerbsWithBody: ["HEAD", "GET", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
          # OPTIONAL: HTTP methods that must not carry a request body
          # Default: ["HEAD", "GET", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
          # When a listed method has a body, the plugin returns HTTP 400. It does not
          # call ModSecurity and it does not call the next handler, including when the
          # WAF is already unhealthy. Methods not on this list are inspected and forwarded.
          #
          # Omitted uses this default. An explicit empty list denies nothing (GET-with-body
          # is inspected like POST). To allow GET-with-body while keeping the other defaults,
          # omit GET from the list. The old keys ignoreBodyForVerbs and ignoreBodyForVerbsDeny
          # are removed; leftover YAML for those keys is ignored.
          
          maxBodySizeBytesForPool: 4194304
          # OPTIONAL: Threshold above which to use ad-hoc allocation instead of pool
          # Default: 5242880 (5 MB)
          # Memory optimization: prevents pool pollution with large buffers
          # 
          # How it works:
          # - Uses req.ContentLength (the parsed size; -1 means unknown, e.g. chunked)
          # - If ContentLength >= 0 and <= threshold: uses pooled bytes.Buffer
          # - If ContentLength > threshold: uses io.ReadAll with ad-hoc allocation
          # - If ContentLength is -1: still uses the pool for the read
          # - After a pooled read, the buffer is returned only when its capacity is <= threshold
          # 
          # Benefits:
          # - Keeps pool efficient for common small requests
          # - Prevents large buffers from staying in pool
          # - Reduces GC pressure from oversized pooled objects
          # - Optimizes memory usage patterns
```


## Local Development

See [docker-compose.local.yml](docker-compose.local.yml) for local development setup.

```bash
# Start development environment
docker-compose -f docker-compose.local.yml up

# Run tests before committing
go test -v && ./Test-Integration.ps1
```

---

More Traefik plugins: [Traefik plugin catalog](https://david-garcia-garcia.github.io/traefik-plugin-catalog/)
