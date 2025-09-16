import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { requireRole, AuthRequest } from '@/middleware/auth';

export async function GET(req: NextRequest) {
  const authReq = req as AuthRequest;
  
  // Check admin role
  const authError = await requireRole('ADMIN')(authReq);
  if (authError) return authError;

  try {
    const users = await prisma.user.findMany({
      select: {
        id: true,
        username: true,
        email: true,
        role: true,
        name: true,
        twoFactorEnabled: true,
        createdAt: true,
        updatedAt: true,
        _count: {
          select: {
            sessions: true,
            refreshTokens: true
          }
        }
      },
      orderBy: {
        createdAt: 'desc'
      }
    });

    // Log admin action
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'ADMIN_LIST_USERS',
        details: `Admin ${authReq.user!.username} listed all users`,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || undefined
      }
    });

    return NextResponse.json({
      users,
      total: users.length
    });

  } catch (error) {
    console.error('Admin users list error:', error);
    return NextResponse.json(
      { error: 'Failed to fetch users' },
      { status: 500 }
    );
  }
}