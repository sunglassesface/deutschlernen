# Deutschlernen

Cloudflare Workers application for the Deutschlernen site.

## Architecture
- Static frontend: `public/index.html`
- API runtime: Cloudflare Worker in `worker.js`
- API handlers: `api/[...route].js`
- Existing Redis REST storage is retained. No data migration or deletion is performed.

## Local development
```bash
npm install
npm run dev
```

## Required Cloudflare Worker secrets
Set these in Worker Settings → Variables and Secrets (never commit their values):
- `KV_REST_API_URL`
- `KV_REST_API_TOKEN`
- `AUTH_SECRET`
- `PASSWORD_PEPPER`
- `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_HASH`)

Optional existing settings: `ADMIN_PASSWORD_HASH`, `DEMO_PASSWORD_HASH`, `RESET_PASSWORD_HASH`.

The app keeps the existing Redis keyspace with the `izin:` prefix. Do not clear or reset Redis during deployment.

## Cloudflare Git build settings
- Build command: leave empty
- Deploy command: `npx wrangler deploy`
