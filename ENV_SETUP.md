# Environment Variables Setup

This document describes the environment variables needed for the encrypted gallery application.

## 📁 File Locations

Create these files in the `pbcs-client` directory:

- `.env.local` - Local development (gitignored, not committed)
- `.env.production` - Production environment (if needed)

## 🔧 Next.js Client Environment Variables

### Required Variables

#### `NEXT_PUBLIC_KEY_SERVER_URL`
- **Description**: URL of the Rust IBOPRF key server
- **Default**: `http://127.0.0.1:9000`
- **Example**: `http://127.0.0.1:9000` (local) or `https://key-server.example.com` (production)
- **Usage**: Used by `lib/keyServer.ts` to communicate with the Rust key server
- **Note**: Must be accessible from the browser (CORS must be enabled on the server)

#### `NEXT_PUBLIC_S3_PRESIGN_API` (Optional)
- **Description**: API endpoint for S3 pre-signed URL generation
- **Default**: `/api/s3/presign`
- **Example**: `/api/s3/presign` (relative) or `https://api.example.com/s3/presign` (absolute)
- **Usage**: Used by `lib/s3.ts` for encrypted S3 backup
- **Note**: Only needed if using S3 backup feature

### Example `.env.local` File

```env
# Rust Key Server URL (local development)
NEXT_PUBLIC_KEY_SERVER_URL=http://127.0.0.1:9000

# S3 Presign API (optional - only if using S3 backup)
# NEXT_PUBLIC_S3_PRESIGN_API=/api/s3/presign
```

### Example `.env.production` File

```env
# Rust Key Server URL (production)
NEXT_PUBLIC_KEY_SERVER_URL=https://key-server.yourdomain.com

# S3 Presign API (production)
NEXT_PUBLIC_S3_PRESIGN_API=https://api.yourdomain.com/s3/presign
```

## 🔐 Server-Side Environment Variables (Next.js API Routes)

If you implement the S3 presign API route (`/api/s3/presign`), you'll need these **server-side only** variables:

### AWS S3 Configuration

```env
# AWS S3 Bucket Name (supports both variable names)
S3_BUCKET_NAME=viosainnext
# Or alternatively: AWS_S3_BUCKET_NAME=viosainnext

# AWS Region
AWS_REGION=ap-south-1

# AWS Access Key ID (server-side only, never expose to client)
AWS_ACCESS_KEY_ID=your-access-key-id

# AWS Secret Access Key (server-side only, never expose to client)
AWS_SECRET_ACCESS_KEY=your-secret-access-key
```

**Your Configuration:**
- Bucket: `viosainnext`
- Region: `ap-south-1` (Asia Pacific - Mumbai)
- Variable names: `S3_BUCKET_NAME` (supported) or `AWS_S3_BUCKET_NAME`

**⚠️ CRITICAL SECURITY NOTE**: 
- These AWS credentials are **NEVER** exposed to the client
- They are only used in Next.js API routes (server-side)
- Use environment variables in your deployment platform (Vercel, AWS, etc.)
- Never commit these to git

## 🦀 Rust Key Server Environment Variables

The Rust key server (`pbcs-key-server`) currently uses hardcoded values, but you can add:

### Optional Variables (if you modify the Rust server)

```env
# Server port (default: 9000)
PORT=9000

# Server address (default: 127.0.0.1)
HOST=127.0.0.1
```

## 📝 Quick Start

1. **Create `.env.local` in `pbcs-client` directory:**
   ```bash
   cd pbcs-client
   touch .env.local
   ```

2. **Add the key server URL:**
   ```env
   NEXT_PUBLIC_KEY_SERVER_URL=http://127.0.0.1:9000
   ```

3. **Restart your Next.js dev server:**
   ```bash
   npm run dev
   ```

## 🔍 Verification

To verify environment variables are loaded:

1. Check browser console - the app should connect to the key server
2. If using S3, check Network tab for API calls to `/api/s3/presign`

## 🚀 Deployment

### Vercel
Add environment variables in Vercel dashboard:
- Settings → Environment Variables
- Add `NEXT_PUBLIC_KEY_SERVER_URL` and other variables

### Other Platforms
- Set environment variables in your deployment platform's configuration
- Ensure `NEXT_PUBLIC_*` variables are available at build time

## ⚠️ Important Notes

1. **`NEXT_PUBLIC_*` prefix**: Required for client-side access in Next.js
2. **No secrets in client**: Never put AWS keys or secrets in `NEXT_PUBLIC_*` variables
3. **CORS**: Ensure the key server allows requests from your Next.js app domain
4. **Git**: `.env.local` is gitignored - never commit secrets


