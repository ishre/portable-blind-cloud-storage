/**
 * Mints HS256 JWTs for the PBCS key server using PBCS_JWT_SECRET.
 * The secret stays server-side and must match pbcs-key-server's PBCS_JWT_SECRET.
 */

import { NextRequest, NextResponse } from "next/server";
import { SignJWT } from "jose";

const TOKEN_EXPIRY: string = "24h";

interface TokenRequestBody {
  userId?: unknown;
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const secretRaw: string | undefined = process.env.PBCS_JWT_SECRET;
  if (!secretRaw || secretRaw.trim().length === 0) {
    return NextResponse.json(
      {
        error:
          "PBCS_JWT_SECRET is not set on the Next.js server. Add it to .env.local (same value as pbcs-key-server).",
      },
      { status: 500 }
    );
  }

  let body: TokenRequestBody;
  try {
    body = (await request.json()) as TokenRequestBody;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const userIdRaw: unknown = body.userId;
  if (typeof userIdRaw !== "string" || userIdRaw.trim().length === 0) {
    return NextResponse.json(
      { error: "userId must be a non-empty string" },
      { status: 400 }
    );
  }

  const userId: string = userIdRaw.trim();
  const secret: Uint8Array = new TextEncoder().encode(secretRaw);

  const token: string = await new SignJWT({})
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime(TOKEN_EXPIRY)
    .sign(secret);

  return NextResponse.json({ token });
}
