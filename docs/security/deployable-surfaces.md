# Deployable surfaces

Awa ships one binary, but its runtime surfaces have different trust boundaries. Production deployments should not expose them all on one listener.

| Surface | Purpose | Recommended exposure |
| --- | --- | --- |
| Admin UI and API (`awa serve`) | Inspect and mutate jobs, queues, runtime and DLQ state | Authenticated operator network |
| Callback receiver | Complete, fail, or heartbeat externally executed jobs | Public or partner-facing only when authenticated |
| Workers and dispatchers | Claim jobs and execute handlers | Internal network |
| Maintenance | Promote, rescue, prune, and refresh metadata | Internal; elected from the worker fleet |
| PostgreSQL | Authoritative storage and coordination | Private network |

## Admin UI

`awa serve` is an operator surface. It includes the dashboard and mutating administration routes and currently can also include callback routes. Put it behind normal authentication and authorization, restrict it with ingress or firewall policy, and prefer a private address.

Do not publish the all-in-one development router to the internet. When callbacks must be reachable externally, run `awa callbacks serve` on a separate listener or mount the callback contract in an existing application. The callback-only router omits the admin API and UI assets.

### What `awa serve` enforces

| Rule | Detail |
| --- | --- |
| A public address with no token is read-only | Bound to anything but a loopback address, with no admin token, `awa serve` turns admin actions off, logs a warning, and the UI says why. Callback routes are off too, because they change jobs. |
| An admin token, if you set one | With `AWA_ADMIN_TOKEN` (or `--admin-token`), every request except a callback must carry the token. |
| Pages on other sites can't change anything | A request that changes something is refused with `403` when the browser says another origin sent it (`Sec-Fetch-Site`, or `Origin` against `Host`). The server sends no CORS headers, so another site can't read its responses either. |
| Admin requests are logged | Each request that changes something is logged under the `awa_ui::audit` target, with its method, path, status and the user name if one was given. |

A loopback address keeps admin actions on with no token, for local development. A token also protects a loopback server from DNS rebinding, where a page on another site points its own host name at `127.0.0.1`.

### Admin token

```bash
export AWA_ADMIN_TOKEN="$(openssl rand -hex 32)"
awa --database-url "$DATABASE_URL" serve --host 0.0.0.0 --port 3000
```

Scripts send it as a bearer token:

```bash
curl -H "Authorization: Bearer $AWA_ADMIN_TOKEN" https://awa.internal.example/api/queues
```

A browser asks for a user name and password. The password is the token. The user name can be anything: it is only written to the audit log, so use your own name. The token is one shared secret, not a login per person, so terminate TLS in front of `awa serve`, keep the token in your secret store, and rotate it by restarting with a new value.

With a token set, an HTTP health probe needs the token too. Use a TCP probe, or give the probe the header.

### Behind an authenticating proxy

For single sign-on, keep `awa serve` on a loopback or private address and let a proxy authenticate every request. With [oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) as a sidecar in the same pod:

```yaml
containers:
  - name: awa-ui
    image: ghcr.io/hardbyte/awa:0.7.0
    args: ["serve", "--host", "127.0.0.1", "--port", "3000"]
    env:
      - name: DATABASE_URL
        valueFrom: { secretKeyRef: { name: awa-db, key: url } }
  - name: oauth2-proxy
    image: quay.io/oauth2-proxy/oauth2-proxy:v7.12.0
    args:
      - --http-address=0.0.0.0:4180
      - --upstream=http://127.0.0.1:3000
      - --provider=oidc
      - --oidc-issuer-url=https://sso.example.com
      - --email-domain=example.com
      - --cookie-secure=true
      - --cookie-samesite=lax
    envFrom:
      - secretRef: { name: awa-oauth2-proxy }  # client id, client secret, cookie secret
    ports:
      - containerPort: 4180
```

Only port 4180 is published, and `awa serve` stays on loopback, so nothing reaches it without passing the proxy. If the proxy runs in another pod, `awa serve` must listen on a pod address: pass `--allow-open-admin` to keep admin actions on, and add a network policy that admits only the proxy. `--allow-open-admin` says that something else authenticates; it adds no check of its own.

The proxy must pass the browser's `Host` header through, or set `X-Forwarded-Host`, so that the cross-origin check can match it against `Origin`. oauth2-proxy does the first by default.

## Common deployment shapes

- **Local development:** admin UI, callback routes, workers, and PostgreSQL can share one machine.
- **Private admin, public callbacks:** place `awa serve` inside the operator network and expose only `awa callbacks serve` through the external load balancer.
- **Application-owned callback API:** mount the verified callback routes in an existing FastAPI, axum, or Flask service.
- **HTTP worker:** an Awa client still needs to claim jobs and dispatch the function. A function endpoint alone does not consume queued work.

See [Callback security](callback-security.md) and [HTTP callbacks](../http-callbacks.md) before exposing callback ingress.
