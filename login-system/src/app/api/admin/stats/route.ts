import { NextRequest, NextResponse } from 'next/server';
import { PrismaClient } from '@prisma/client';
import { authenticate } from '@/middleware/auth';

const prisma = new PrismaClient();

export async function GET(req: NextRequest) {
  try {
    const authReq = await authenticate(req);
    if (!authReq.user) {
      return NextResponse.json(
        { error: 'Unauthorized' },
        { status: 401 }
      );
    }

    if (authReq.user.role !== 'ADMIN') {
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