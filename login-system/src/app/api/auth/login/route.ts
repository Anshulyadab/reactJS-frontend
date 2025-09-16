import { NextRequest, NextResponse } from 'next/server';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import * as speakeasy from 'speakeasy';
import { v4 as uuidv4 } from 'uuid';

const prisma = new PrismaClient();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  twoFactorToken: z.string().optional(),
  backupCode: z.string().optional()
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { email, password, twoFactorToken, backupCode } = loginSchema.parse(body);

    const user = await prisma.user.findUnique({
      where: { email },
      include: {
        backupCodes: {
          where: { used: false }
        }
      }
    });

    if (!user) {
      return NextResponse.json(
        { error: 'Invalid credentials' },
        { status: 401 }
      );
    }

    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      return NextResponse.json(
        { error: 'Invalid credentials' },
        { status: 401 }
      );
    }

    // Check if 2FA is enabled
    if (user.twoFactorEnabled) {
      let twoFactorValid = false;

      if (twoFactorToken && user.twoFactorSecret) {
        // Verify OTP token
        twoFactorValid = speakeasy.totp.verify({
          secret: user.twoFactorSecret,
          encoding: 'base32',
          token: twoFactorToken,
          window: 2
        });
      } else if (backupCode) {
        // Verify backup code
        for (const storedCode of user.backupCodes) {
          const isValid = await bcrypt.compare(backupCode, storedCode.code);
          if (isValid) {
            // Mark backup code as used
            await prisma.backupCode.update({
              where: { id: storedCode.id },
              data: { used: true, usedAt: new Date() }
            });
            twoFactorValid = true;
            break;
          }
        }
      }

      if (!twoFactorValid) {
        return NextResponse.json(
          { error: '2FA token required or invalid' },
          { status: 401 }
        );
      }
    }

    // Generate JTI for session tracking
    const jti = uuidv4();

    const accessToken = jwt.sign(
      { id: user.id, email: user.email, role: user.role, jti },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );

    const refreshToken = jwt.sign(
      { id: user.id, jti },
      process.env.REFRESH_TOKEN_SECRET!,
      { expiresIn: '7d' }
    );

    // Create session record
    await prisma.session.create({
      data: {
        jti,
        userId: user.id,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || 'unknown',
        lastSeen: new Date()
      }
    });

    await prisma.refreshToken.create({
      data: {
        token: refreshToken,
        userId: user.id,
        jti
      }
    });

    // Create audit log for successful login
    await prisma.auditLog.create({
      data: {
        userId: user.id,
        action: user.twoFactorEnabled ? 'LOGIN_2FA_SUCCESS' : 'LOGIN_SUCCESS',
        details: user.twoFactorEnabled ? 
          (twoFactorToken ? 'Login with 2FA token' : 'Login with backup code') : 
          'Standard login',
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      accessToken,
      refreshToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        twoFactorEnabled: user.twoFactorEnabled
      }
    });
  } catch (error) {
    if (error instanceof z.ZodError) {
      return NextResponse.json(
        { error: error.errors },
        { status: 400 }
      );
    }
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}