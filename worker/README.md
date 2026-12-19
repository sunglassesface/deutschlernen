# Deutschlernen — new Cloudflare D1 API

This folder contains a new, independent Cloudflare Worker API. It does not use Redis or the legacy Vercel API.

## Files
- `index.js`: Worker request handler and API routes.
- `wrangler.toml.example`: configuration template. Copy it to `wrangler.toml` and replace the D1 database ID.

## Required Worker configuration
Bind the D1 database as `DB`. Add encrypted secrets:
- `AUTH_SECRET`: long random secret (at least 32 random bytes).
- `PASSWORD_PEPPER`: separate long random secret.
- `ADMIN_PASSWORD`: initial admin password (unless an admin password hash is provisioned in D1).

## Important
The D1 schema has not been applied yet. Do not deploy this Worker to production until the final schema migration is prepared and applied. The frontend is not switched to this API yet. Legacy Redis/Vercel files remain untouched.
