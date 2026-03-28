# Environment Variables Setup

This document describes the environment variables needed for the encrypted gallery application.

## File Locations

Create these files in the `pbcs-client` directory:

- `.env.local` - Local development (gitignored, not committed)
- `.env.production` - Production environment (if needed)

## Next.js Client Environment Variables

### Required Variables

#### `NEXT_PUBLIC_KEY_SERVER_URL`

- **Description**: URL of the Rust IBOPRF key server
- **Default**: `http://127.0.0.1:9000`
- **Example**: `http://127.0.0.1:9000` (local) or `https://key-server.example.com` (production)
- **Usage**: Used by `lib/keyServer.ts` to communicate with the Rust key server
- **Note**: Must be accessible from the browser (CORS must be enabled on the server)

#### `PBCS_JWT_SECRET` (server-side)

- **Description**: Shared secret for signing JWTs; must match `pbcs-key-server` `PBCS_JWT_SECRET`
- **Usage**: `app/api/auth/token/route.ts`

### Optional: Cloud backup (Google Cloud Storage)

#### `NEXT_PUBLIC_GCS_PRESIGN_API`

- **Description**: API route that mints GCS v4 signed URLs
- **Default**: `/api/gcs/presign`
- **Usage**: Used by `lib/gcs.ts`

### Example `.env.local` File

```env
NEXT_PUBLIC_KEY_SERVER_URL=http://127.0.0.1:9000
PBCS_JWT_SECRET=dev-jwt-secret-change-in-production-12345

# GCS backup (optional)
GOOGLE_APPLICATION_CREDENTIALS=./gen-lang-client-0462415686-2fa2b4317619.json
GCS_BUCKET_NAME=your-bucket-name
# NEXT_PUBLIC_GCS_PRESIGN_API=/api/gcs/presign
```

### Example `.env.production` File

```env
NEXT_PUBLIC_KEY_SERVER_URL=https://key-server.yourdomain.com
PBCS_JWT_SECRET=...
GOOGLE_APPLICATION_CREDENTIALS=/secure/path/service-account.json
GCS_BUCKET_NAME=your-bucket-name
```

## Server-Side Environment Variables (Next.js API Routes)

### Google Cloud Storage (`/api/gcs/presign`)

```env
# Path to service account JSON (standard GCP env var; not exposed to the browser)
GOOGLE_APPLICATION_CREDENTIALS=./your-service-account.json

# Target bucket (must exist; grant the service account object read/write/delete)
GCS_BUCKET_NAME=your-bucket-name
```

**Security**

- Never commit the service account JSON; add key filenames to `.gitignore`
- Do not use `NEXT_PUBLIC_*` for credentials or bucket secrets

## Rust Key Server Environment Variables

See `pbcs-key-server/.env` (e.g. `PBCS_JWT_SECRET`, `PBCS_MSK_ENCRYPTION_KEY`).

## Quick Start

1. Create `.env.local` in `pbcs-client`
2. Set `NEXT_PUBLIC_KEY_SERVER_URL` and `PBCS_JWT_SECRET`
3. For GCS backup, set `GOOGLE_APPLICATION_CREDENTIALS` and `GCS_BUCKET_NAME`
4. Restart `npm run dev`

## Verification

1. Browser console: app should reach the key server after unlock
2. With GCS enabled: Network tab should show `POST /api/gcs/presign` then `PUT` to `storage.googleapis.com`

## Deployment

Set variables in your host (Vercel, etc.). `NEXT_PUBLIC_*` values are embedded at build time.

## Important Notes

1. **`NEXT_PUBLIC_*` prefix**: Required for client-side access in Next.js
2. **No secrets in client**: Service account keys stay server-only
3. **CORS**: Key server must allow your app origin
4. **Git**: `.env.local` is gitignored
