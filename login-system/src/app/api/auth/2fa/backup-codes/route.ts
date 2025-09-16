import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { authenticate, AuthRequest } from '@/middleware/auth';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';

export async function POST(request: NextRequest) {
  const authReq = request as AuthRequest;
  const authError = await authenticate(authReq);
  if (authError) return authError;

  try {
    const userId = authReq.user!.id;

    // 检查用户是否已启用 2FA
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { 
        twoFactorEnabled: true,
        backupCodes: {
          where: { used: false }
        }
      }
    });

    if (!user?.twoFactorEnabled) {
      return NextResponse.json(
        { error: '2FA must be enabled first' },
        { status: 400 }
      );
    }

    // 检查是否已有未使用的备份码
    if (user.backupCodes.length > 0) {
      return NextResponse.json(
        { error: 'Backup codes already exist. Use existing codes or regenerate them.' },
        { status: 400 }
      );
    }

    // 生成10个备份码
    const backupCodes: string[] = [];
    const hashedCodes: { code: string; userId: string }[] = [];

    for (let i = 0; i < 10; i++) {
      // 生成8位随机码
      const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      backupCodes.push(code);
      
      // 哈希存储
      const hashedCode = await bcrypt.hash(code, 12);
      hashedCodes.push({
        code: hashedCode,
        userId
      });
    }

    // 批量插入备份码
    for (const hashedCode of hashedCodes) {
      await prisma.backupCode.create({
        data: hashedCode
      });
    }

    // 创建审计日志
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'BACKUP_CODES_GENERATED',
        details: 'Generated 10 backup codes',
        ipAddress: request.headers.get('x-forwarded-for') || 
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      backupCodes,
      message: 'Store these backup codes in a safe place. Each code can only be used once.'
    });

  } catch (error) {
    console.error('Backup codes generation error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}

export async function DELETE(request: NextRequest) {
  const authReq = request as AuthRequest;
  const authError = await authenticate(authReq);
  if (authError) return authError;

  try {
    const userId = authReq.user!.id;

    // 删除所有备份码
    await prisma.backupCode.deleteMany({
      where: { userId }
    });

    // 创建审计日志
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'BACKUP_CODES_REVOKED',
        details: 'All backup codes revoked',
        ipAddress: request.headers.get('x-forwarded-for') || 
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      message: 'All backup codes have been revoked'
    });

  } catch (error) {
    console.error('Backup codes revocation error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}