import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import * as speakeasy from 'speakeasy';
import { v4 as uuidv4 } from 'uuid';
import { withLoginSecurity, secureCookieOptions, generateCSRFToken, getClientIP, handleCORS } from '@/lib/security';
import { recordLogin, recordSession, measureLoginTime } from '@/lib/metrics';
import { logAuthEvent } from '@/lib/logger';
import { trackFailedLogin, trackSuspiciousLogin } from '@/lib/alerts';

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  twoFactorToken: z.string().optional(),
  backupCode: z.string().optional()
});

// Handle CORS preflight requests
export async function OPTIONS(req: NextRequest) {
  const corsResponse = handleCORS(req);
  return corsResponse || new NextResponse(null, { status: 200 });
}

export async function POST(req: NextRequest) {
  return withLoginSecurity(async () => {
    const endTimer = measureLoginTime();
    const requestId = req.headers.get('X-Request-ID') || 'unknown';
    const clientIP = getClientIP(req);
    const userAgent = req.headers.get('user-agent') || 'unknown';
    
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
      logAuthEvent(requestId, 'LOGIN_FAILED', {
        email,
        ipAddress: clientIP,
        userAgent,
        success: false,
        error: 'Invalid credentials'
      });
      await trackFailedLogin(clientIP, email, requestId);
      recordLogin(false);
      endTimer();
      return NextResponse.json(
        { error: 'Invalid credentials' },
        { status: 401 }
      );
    }

    const passwordMatch = await bcrypt.compare(password, user.password);
    if (!passwordMatch) {
      logAuthEvent(requestId, 'LOGIN_FAILED', {
        userId: user.id,
        email: user.email,
        ipAddress: clientIP,
        userAgent,
        success: false,
        error: 'Invalid password'
      });
      await trackFailedLogin(clientIP, user.email, requestId);
      recordLogin(false);
      endTimer();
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
        logAuthEvent(requestId, 'LOGIN_2FA_FAILED', {
          userId: user.id,
          email: user.email,
          ipAddress: clientIP,
          userAgent,
          success: false,
          error: '2FA token invalid'
        });
        recordLogin(false, user.twoFactorEnabled ? '2fa' : 'password');
        endTimer();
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
        userAgent: req.headers.get('user-agent') || 'unknown',
        ipAddress: (req.headers.get('x-forwarded-for')?.split(',')[0].trim()) ||
                  req.headers.get('x-real-ip') || 
                  'unknown'
      }
    });

    await prisma.refreshToken.create({
      data: {
        token: refreshToken,
        userId: user.id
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
        ipAddress: (req.headers.get('x-forwarded-for')?.split(',')[0].trim()) ||
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || 'unknown'
      }
    });

    // Generate CSRF token
    const csrfToken = generateCSRFToken();

    // Record successful login metrics
    const loginMethod = user.twoFactorEnabled ? 
      (twoFactorToken ? '2fa' : 'backup') : 'password';
    
    // Log successful authentication
    logAuthEvent(requestId, user.twoFactorEnabled ? 'LOGIN_2FA_SUCCESS' : 'LOGIN_SUCCESS', {
      userId: user.id,
      email: user.email,
      ipAddress: clientIP,
      userAgent,
      success: true,
      duration: endTimer()
    });
    
    // Track suspicious login patterns
    await trackSuspiciousLogin(user.id, clientIP, userAgent, undefined, requestId);
    
    recordLogin(true, loginMethod as any);
    recordSession(user.role);

    return NextResponse.json({
      accessToken,
      csrfToken,
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        twoFactorEnabled: user.twoFactorEnabled
      }
    }, {
      headers: {
        'Set-Cookie': `refreshToken=${refreshToken}; HttpOnly; Secure=${process.env.NODE_ENV === 'production'}; SameSite=Strict; Path=/; Max-Age=${7 * 24 * 60 * 60}`
      }
    });
  } catch (error) {
    if (error instanceof z.ZodError) {
      return NextResponse.json(
        { error: error.issues },
        { status: 400 }
      );
    }
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );}
  })(req);
}