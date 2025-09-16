import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { secureCookieOptions, generateCSRFToken } from '@/lib/security';
import { recordRefresh, measureRefreshTime } from '@/lib/metrics';

export async function POST(req: NextRequest) {
  const endTimer = measureRefreshTime();
  
  try {
    // Get refresh token from cookie instead of Authorization header
    const refreshToken = req.cookies.get('refreshToken')?.value;
    
    if (!refreshToken) {
      recordRefresh(false);
      endTimer();
      return NextResponse.json(
        { error: 'No refresh token provided' },
        { status: 401 }
      );
    }

    const storedToken = await prisma.refreshToken.findUnique({
      where: { token: refreshToken },
      include: { user: true }
    });

    if (!storedToken) {
      return NextResponse.json(
        { error: 'Invalid refresh token' },
        { status: 401 }
      );
    }

    let payload;
    try {
      payload = jwt.verify(refreshToken, process.env.REFRESH_TOKEN_SECRET!) as jwt.JwtPayload;
    } catch (error) {
      await prisma.refreshToken.delete({
        where: { id: storedToken.id }
      });
      return NextResponse.json(
        { error: 'Invalid refresh token' },
        { status: 401 }
      );
    }

    const user = await prisma.user.findUnique({
      where: { id: payload.id }
    });

    if (!user) {
      return NextResponse.json(
        { error: 'User not found' },
        { status: 401 }
      );
    }

    const accessToken = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );

    const newRefreshToken = jwt.sign(
      { id: user.id },
      process.env.REFRESH_TOKEN_SECRET!,
      { expiresIn: '7d' }
    );

    await prisma.refreshToken.update({
      where: { id: storedToken.id },
      data: { token: newRefreshToken }
    });

    // Generate CSRF token
    const csrfToken = generateCSRFToken();

    // Record successful refresh
    recordRefresh(true);
    endTimer();

    return NextResponse.json({
      accessToken,
      csrfToken
    }, {
      headers: {
        'Set-Cookie': `refreshToken=${newRefreshToken}; ${Object.entries(secureCookieOptions)
          .map(([key, value]) => `${key}=${value}`)
          .join('; ')}`
      }
    });
  } catch (error) {
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}