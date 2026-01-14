# S3 Integration Quick Start

## 🚀 5-Minute Setup

### Step 1: Install AWS SDK

```bash
cd pbcs-client
npm install @aws-sdk/client-s3 @aws-sdk/s3-request-presigner
```

### Step 2: Create AWS S3 Bucket

1. Go to [AWS Console](https://console.aws.amazon.com/s3/)
2. Create bucket: `viosainnext` (or your bucket name)
3. Region: `ap-south-1` (Asia Pacific - Mumbai) or your choice
4. ✅ Block public access (keep enabled)

### Step 3: Create IAM User

1. Go to [IAM Console](https://console.aws.amazon.com/iam/)
2. Create user: `pbcs-s3-access`
3. Attach policy (see full guide for JSON)
4. Save **Access Key ID** and **Secret Access Key**

### Step 4: Configure Environment

Create `pbcs-client/.env.local`:

```env
S3_BUCKET_NAME=viosainnext
AWS_REGION=ap-south-1
AWS_ACCESS_KEY_ID=your-access-key-id
AWS_SECRET_ACCESS_KEY=your-secret-key
```

### Step 5: Test

```bash
npm run dev
```

1. Open `http://localhost:3000`
2. Unlock with password
3. Upload a file
4. Check browser console for S3 upload status

## ✅ Done!

The API route is already implemented at `app/api/s3/presign/route.ts`.

For detailed instructions, see `S3_INTEGRATION_GUIDE.md`.

