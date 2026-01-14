# S3 Integration Guide

Complete step-by-step guide for integrating AWS S3 encrypted backup into your gallery application.

## 📋 Table of Contents

1. [Prerequisites](#prerequisites)
2. [AWS S3 Setup](#aws-s3-setup)
3. [Install Dependencies](#install-dependencies)
4. [Environment Variables](#environment-variables)
5. [API Route Implementation](#api-route-implementation)
6. [Testing](#testing)
7. [How It Works](#how-it-works)
8. [Troubleshooting](#troubleshooting)

---

## Prerequisites

- AWS Account
- Next.js project with App Router
- Node.js 18+ installed
- Basic understanding of AWS S3

---

## AWS S3 Setup

### Step 1: Create S3 Bucket

1. Log in to [AWS Console](https://console.aws.amazon.com/)
2. Navigate to **S3** service
3. Click **Create bucket**
4. Configure:
   - **Bucket name**: `viosainnext` (or your choice)
   - **Region**: `ap-south-1` (Asia Pacific - Mumbai) or your preferred region
   - **Block Public Access**: ✅ Keep enabled (we use pre-signed URLs)
   - **Versioning**: Optional (recommended for production)
   - **Encryption**: ✅ Enable (SSE-S3 or SSE-KMS)
5. Click **Create bucket**

### Step 2: Create IAM User for S3 Access

1. Navigate to **IAM** → **Users**
2. Click **Create user**
3. **User name**: `pbcs-s3-access`
4. **Access type**: ✅ Programmatic access
5. Click **Next: Permissions**

### Step 3: Attach S3 Policy

1. Click **Attach policies directly**
2. Click **Create policy**
3. Switch to **JSON** tab and paste:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteObject"
      ],
      "Resource": "arn:aws:s3:::viosainnext/*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket"
      ],
      "Resource": "arn:aws:s3:::viosainnext"
    }
  ]
}
```

**Note**: Replace `viosainnext` with your actual bucket name if different.

4. **Name**: `pbcs-s3-policy`
5. Click **Create policy**
6. Go back to user creation, refresh, and attach `pbcs-s3-policy`
7. Click **Next** → **Create user**

### Step 4: Save Credentials

⚠️ **IMPORTANT**: Save these immediately (you won't see them again):
- **Access Key ID**: `AKIA...`
- **Secret Access Key**: `...`

---

## Install Dependencies

Install AWS SDK for JavaScript v3:

```bash
cd pbcs-client
npm install @aws-sdk/client-s3 @aws-sdk/s3-request-presigner
```

---

## Environment Variables

### Step 1: Create `.env.local`

Create or update `pbcs-client/.env.local`:

```env
# AWS S3 Configuration (SERVER-SIDE ONLY)
# Supports both S3_BUCKET_NAME and AWS_S3_BUCKET_NAME
S3_BUCKET_NAME=viosainnext
AWS_REGION=ap-south-1
AWS_ACCESS_KEY_ID=your-access-key-id-here
AWS_SECRET_ACCESS_KEY=your-secret-access-key-here

# Client-side (optional - defaults work)
NEXT_PUBLIC_KEY_SERVER_URL=http://127.0.0.1:9000
NEXT_PUBLIC_S3_PRESIGN_API=/api/s3/presign
```

### Step 2: Production Environment

For production (Vercel, AWS, etc.), set these in your deployment platform:

**Vercel:**
1. Go to Project → Settings → Environment Variables
2. Add all variables (mark as "Production", "Preview", "Development" as needed)

**Other Platforms:**
- Set environment variables in your platform's configuration
- Ensure they're available at build/runtime

---

## API Route Implementation

The API route is already created at `app/api/s3/presign/route.ts`.

### What It Does

1. **Validates** AWS credentials and bucket name
2. **Parses** request: `{ user_id, item_id, operation }`
3. **Generates** S3 key: `pbcs-gallery/{userId}/{itemId}.bin`
4. **Creates** pre-signed URL (valid for 1 hour)
5. **Returns** `{ url, s3Key }`

### Security Features

- ✅ Server-side only (credentials never exposed)
- ✅ Input sanitization (prevents path traversal)
- ✅ Time-limited URLs (1 hour expiry)
- ✅ Operation-specific URLs (upload vs download)

---

## Testing

### Step 1: Start Your Servers

```bash
# Terminal 1: Start Rust key server
cd pbcs-key-server
cargo run

# Terminal 2: Start Next.js app
cd pbcs-client
npm run dev
```

### Step 2: Test Pre-Signed URL Generation

Use Postman or curl:

```bash
curl -X POST http://localhost:3000/api/s3/presign \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "test_user",
    "item_id": "test_item_123",
    "operation": "upload"
  }'
```

**Expected Response:**
```json
{
  "url": "https://pbcs-gallery-backups.s3.amazonaws.com/pbcs-gallery/test_user/test_item_123.bin?X-Amz-Algorithm=...",
  "s3Key": "pbcs-gallery/test_user/test_item_123.bin"
}
```

### Step 3: Test Full Flow

1. **Open app**: `http://localhost:3000`
2. **Enter password** and unlock
3. **Upload a file** (image or text)
4. **Check browser console** for:
   - ✅ "S3 upload successful" (or warning if failed)
   - ✅ Item should have `s3Key` in IndexedDB

### Step 4: Verify S3 Upload

1. Go to AWS Console → S3 → Your bucket
2. Navigate to `pbcs-gallery/{userId}/`
3. You should see `.bin` files
4. Download and verify it's JSON with `ciphertext_b64` and `iv_b64`

---

## How It Works

### Upload Flow

```
1. User uploads file
   ↓
2. File encrypted client-side (AES-256-GCM)
   ↓
3. Saved to IndexedDB immediately
   ↓
4. Background: Request pre-signed URL from /api/s3/presign
   ↓
5. Upload encrypted blob to S3 using pre-signed URL
   ↓
6. Update IndexedDB with s3Key
```

### Download Flow

```
1. User clicks item (if not in IndexedDB)
   ↓
2. Request pre-signed URL for download
   ↓
3. Download encrypted blob from S3
   ↓
4. Save to IndexedDB for future use
   ↓
5. Decrypt and display
```

### Security Guarantees

- 🔒 **No plaintext in S3**: Only ciphertext + IV
- 🔒 **No AWS credentials in client**: Server-side only
- 🔒 **Time-limited access**: URLs expire in 1 hour
- 🔒 **IndexedDB is source of truth**: S3 is backup only
- 🔒 **Non-fatal failures**: App works even if S3 fails

---

## Troubleshooting

### Error: "AWS credentials not configured"

**Solution**: Check `.env.local` has:
- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_S3_BUCKET_NAME`
- `AWS_REGION`

### Error: "Access Denied" from S3

**Solution**: 
1. Check IAM user has correct permissions
2. Verify bucket name matches
3. Check bucket region matches `AWS_REGION`

### Error: "CORS" in browser

**Solution**: 
- Pre-signed URLs don't need CORS (direct S3 access)
- If using custom domain, configure CORS in S3 bucket

### S3 Upload Fails Silently

**Check**:
1. Browser console for errors
2. Network tab for failed requests
3. AWS CloudWatch logs (if enabled)
4. Item still works (IndexedDB has it)

### Pre-Signed URL Expires

**Solution**: 
- URLs are valid for 1 hour
- App automatically requests new URLs
- If expired, user can retry the operation

---

## Production Checklist

- [ ] S3 bucket created with encryption enabled
- [ ] IAM user with minimal permissions
- [ ] Environment variables set in deployment platform
- [ ] Bucket versioning enabled (optional but recommended)
- [ ] CloudWatch logging enabled (optional)
- [ ] Lifecycle policies configured (optional, for old backups)
- [ ] Backup strategy defined (cross-region replication, etc.)

---

## Cost Estimation

**S3 Pricing** (approximate):
- Storage: $0.023/GB/month (Standard)
- PUT requests: $0.005 per 1,000
- GET requests: $0.0004 per 1,000

**Example**: 1000 users, 10 items each, 1MB average
- Storage: ~10GB = $0.23/month
- Requests: ~20,000/month = $0.10/month
- **Total**: ~$0.33/month

---

## Next Steps

1. ✅ S3 integration complete
2. 🔄 Optional: Add S3 listing endpoint for full sync
3. 🔄 Optional: Add S3 deletion endpoint
4. 🔄 Optional: Add sync status indicator in UI
5. 🔄 Optional: Add retry mechanism for failed uploads

---

## Security Reminders

⚠️ **NEVER**:
- Commit `.env.local` to git
- Expose AWS credentials to client
- Store plaintext in S3
- Use public S3 buckets

✅ **ALWAYS**:
- Use pre-signed URLs
- Encrypt before upload
- Validate inputs server-side
- Monitor AWS CloudTrail for access logs

