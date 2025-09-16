import { NextRequest, NextResponse } from 'next/server';
import { PrismaClient } from '@prisma/client';
import { verifyToken } from '@/middleware/auth';
import * as speakeasy from 'speakeasy';
import bcrypt from 'bcryptjs';
import { z } from 'zod';

const prisma = new PrismaClient();

const verifySchema = z.object({
  token: z.string().min(6).max(6)
});

export async function POST(request: NextRequest) {
  try {
    // 验证用户身份
    const authResult = await verifyToken(request);
    if (!authResult.success || !authResult.user) {
      return NextResponse.json(
        { error: 'Unauthorized' },
        { status: 401 }
      );
    }

    const userId = authResult.user.id;
    const body = await request.json();

    // 验证输入
    const validation = verifySchema.safeParse(body);
    if (!validation.success) {
      return NextResponse.json(
        { error: 'Invalid token format' },
        { status: 400 }
      );
    }

    const { token } = validation.data;

    // 获取用户的 2FA 密钥
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { 
        twoFactorSecret: true, 
        twoFactorEnabled: true,
        email: true 
      }
    });

    if (!user?.twoFactorSecret) {
      return NextResponse.json(
        { error: '2FA setup not initiated' },
        { status: 400 }
      );
    }

    if (user.twoFactorEnabled) {
      return NextResponse.json(
        { error: '2FA is already enabled' },
        { status: 400 }
      );
    }

    // 验证 OTP
    const verified = speakeasy.totp.verify({
      secret: user.twoFactorSecret,
      encoding: 'base32',
      token: token,
      window: 2 // 允许前后2个时间窗口的容错
    });

    if (!verified) {
      // 创建失败的审计日志
      await prisma.auditLog.create({
        data: {
          userId,
          action: '2FA_VERIFY_FAILED',
          details: 'Invalid OTP token provided',
          ipAddress: request.headers.get('x-forwarded-for') || 
                    request.headers.get('x-real-ip') || 
                    'unknown',
          userAgent: request.headers.get('user-agent') || 'unknown'
        }
      });

      return NextResponse.json(
        { error: 'Invalid token' },
        { status: 400 }
      );
    }

    // 启用 2FA
    await prisma.user.update({
      where: { id: userId },
      data: { twoFactorEnabled: true }
    });

    // 创建成功的审计日志
    await prisma.auditLog.create({
      data: {
        userId,
        action: '2FA_ENABLED',
        details: '2FA successfully enabled for user',
        ipAddress: request.headers.get('x-forwarded-for') || 
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      success: true,
      message: '2FA has been successfully enabled'
    });

  } catch (error) {
    console.error('2FA verify error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}