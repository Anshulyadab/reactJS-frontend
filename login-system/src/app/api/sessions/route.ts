import { NextRequest, NextResponse } from 'next/server';
import { PrismaClient } from '@prisma/client';
import { verifyToken } from '@/middleware/auth';

const prisma = new PrismaClient();

export async function GET(request: NextRequest) {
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

    // 获取用户的所有活跃会话
    const sessions = await prisma.session.findMany({
      where: { 
        userId,
        revoked: false
      },
      select: {
        id: true,
        jti: true,
        ipAddress: true,
        userAgent: true,
        createdAt: true,
        lastSeen: true
      },
      orderBy: {
        lastSeen: 'desc'
      }
    });

    return NextResponse.json({
      sessions: sessions.map(session => ({
        id: session.id,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        lastSeen: session.lastSeen,
        isCurrent: session.jti === authResult.jti
      }))
    });

  } catch (error) {
    console.error('Sessions list error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}

export async function DELETE(request: NextRequest) {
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
    const currentJti = authResult.jti;

    // 撤销除当前会话外的所有会话
    const result = await prisma.session.updateMany({
      where: { 
        userId,
        jti: { not: currentJti },
        revoked: false
      },
      data: { revoked: true }
    });

    // 创建审计日志
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'ALL_SESSIONS_REVOKED',
        details: `Revoked ${result.count} sessions`,
        ipAddress: request.headers.get('x-forwarded-for') || 
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      message: `Successfully revoked ${result.count} sessions`,
      revokedCount: result.count
    });

  } catch (error) {
    console.error('Sessions revocation error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}