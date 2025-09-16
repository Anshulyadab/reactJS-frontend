import { NextRequest, NextResponse } from 'next/server';
import { PrismaClient } from '@prisma/client';
import { verifyToken } from '@/middleware/auth';
import * as speakeasy from 'speakeasy';
import * as QRCode from 'qrcode';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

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

    // 检查用户是否已启用 2FA
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { twoFactorEnabled: true }
    });

    if (user?.twoFactorEnabled) {
      return NextResponse.json(
        { error: '2FA is already enabled' },
        { status: 400 }
      );
    }

    // 生成 2FA 密钥
    const secret = speakeasy.generateSecret({
      name: `Login System (${authResult.user.email})`,
      issuer: 'Login System',
      length: 32
    });

    // 加密密钥存储
    const hashedSecret = await bcrypt.hash(secret.base32, 12);

    // 更新用户的 2FA 密钥（但不启用）
    await prisma.user.update({
      where: { id: userId },
      data: { twoFactorSecret: hashedSecret }
    });

    // 生成 QR 码
    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url!);

    // 创建审计日志
    await prisma.auditLog.create({
      data: {
        userId,
        action: '2FA_SETUP_INITIATED',
        details: 'User initiated 2FA setup',
        ipAddress: request.headers.get('x-forwarded-for') || 
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      qrCode: qrCodeUrl,
      secret: secret.base32,
      message: 'Scan the QR code with your authenticator app and verify to enable 2FA'
    });

  } catch (error) {
    console.error('2FA setup error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}