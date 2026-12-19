# Deutschlernen — Cloudflare D1 API

This directory contains the replacement API for the Deutschlernen site. It uses Cloudflare Workers and D1 only; it does not depend on Redis, Upstash, Supabase, or the legacy Vercel API.

## Files
- `index.js`: Worker request handler and API routes.
- `schema.sql`: initial D1 tables and indexes. Apply it to the D1 database before deploying.
- `wrangler.toml.example`: configuration template. Copy it to `wrangler.toml` inside this directory and replace the placeholder with the real D1 database ID.

## D1 binding
The Worker expects a D1 binding named `DB`. The database name in the example is `deutschlernen-db`.

## Required encrypted Worker secrets
Set these in the Cloudflare Worker settings (do not commit them to GitHub):
- `AUTH_SECRET`: a cryptographically random secret with at least 32 random bytes.
- `PASSWORD_PEPPER`: a separate cryptographically random secret with at least 32 random bytes.
- `ADMIN_PASSWORD`: the initial administrator password. After signing in, the admin password can be changed through the site's password settings.

Passwords saved through the API use PBKDF2-SHA-256 with a fresh random salt. The initial `ADMIN_PASSWORD` secret is used only until an admin password hash is saved in D1.

## API behavior
The Worker preserves the current frontend's API paths and response shapes, including:
- registration/login verification requests and admin approval,
- admin login and password settings,
- user state synchronization,
- user list/create/edit/lock/delete,
- global demo settings.

The current site uses an admin-visible six-digit code/request approval flow; this API preserves that behavior. It does not send email.

## Safe rollout
1. Apply `schema.sql` to the D1 database.
2. Configure the D1 binding and encrypted secrets.
3. Deploy and test the Worker independently.
4. Only after successful testing, point the site's `/api` route to the Worker.

Do not remove or overwrite the legacy Vercel/Redis files as part of this migration. The frontend has not yet been switched to the Worker.
