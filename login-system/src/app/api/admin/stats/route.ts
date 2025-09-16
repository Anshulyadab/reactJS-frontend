import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { authenticate, AuthRequest } from '@/middleware/auth';

export async function GET(req: NextRequest) {
  try {
    const authReq = req as AuthRequest;
    const authError = await authenticate(authReq);
    if (authError) return authError;

    if (authReq.user!.role !== 'ADMIN') {
      return NextResponse.json(
        { error: 'Forbidden' },
        { status: 403 }
      );
    }

    const [
      totalUsers,
      activeUsers,
      totalAuditLogs
    ] = await Promise.all([
      prisma.user.count(),
      prisma.user.count({
        where: {
          refreshTokens: {
            some: {}
          }
        }
      }),
      prisma.auditLog.count()
    ]);

    const recentAuditLogs = await prisma.auditLog.findMany({
      take: 10,
      orderBy: {
        createdAt: 'desc'
      },
      include: {
        user: {
          select: {
            username: true,
            email: true
          }
        }
      }
    });

    return NextResponse.json({
      stats: {
        totalUsers,
        activeUsers,
        totalAuditLogs
      },
      recentActivity: recentAuditLogs
    });
  } catch (error) {
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}