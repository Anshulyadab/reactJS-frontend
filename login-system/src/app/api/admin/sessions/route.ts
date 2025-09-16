import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { requireRole, AuthRequest } from '@/middleware/auth';

export async function GET(req: NextRequest) {
  const authReq = req as AuthRequest;
  
  // Check admin role
  const authError = await requireRole('ADMIN')(authReq);
  if (authError) return authError;

  try {
    const { searchParams } = new URL(req.url);
    const page = parseInt(searchParams.get('page') || '1');
    const limit = parseInt(searchParams.get('limit') || '50');
    const userId = searchParams.get('userId');
    const active = searchParams.get('active');

    const skip = (page - 1) * limit;

    // Build where clause
    const where: any = {};
    if (userId) {
      where.userId = userId;
    }
    if (active === 'true') {
      where.revoked = false;
    } else if (active === 'false') {
      where.revoked = true;
    }

    const [sessions, total] = await Promise.all([
      prisma.session.findMany({
        where,
        include: {
          user: {
            select: {
              id: true,
              username: true,
              email: true,
              role: true
            }
          }
        },
        orderBy: {
          createdAt: 'desc'
        },
        skip,
        take: limit
      }),
      prisma.session.count({ where })
    ]);

    // Log admin action
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'ADMIN_LIST_SESSIONS',
        details: `Admin ${authReq.user!.username} listed sessions (page ${page}, filters: ${JSON.stringify({ userId, active })})`,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || undefined
      }
    });

    return NextResponse.json({
      sessions,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    console.error('Admin sessions list error:', error);
    return NextResponse.json(
      { error: 'Failed to fetch sessions' },
      { status: 500 }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const authReq = req as AuthRequest;
  
  // Check admin role
  const authError = await requireRole('ADMIN')(authReq);
  if (authError) return authError;

  try {
    const { searchParams } = new URL(req.url);
    const userId = searchParams.get('userId');

    if (!userId) {
      return NextResponse.json(
        { error: 'userId parameter is required' },
        { status: 400 }
      );
    }

    // Get user info for logging
    const targetUser = await prisma.user.findUnique({
      where: { id: userId },
      select: { username: true }
    });

    if (!targetUser) {
      return NextResponse.json(
        { error: 'User not found' },
        { status: 404 }
      );
    }

    // Revoke all sessions for the user
    const result = await prisma.session.updateMany({
      where: { 
        userId,
        revoked: false
      },
      data: { 
        revoked: true,
        revokedAt: new Date()
      }
    });

    // Log admin action
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'ADMIN_REVOKE_USER_SESSIONS',
        details: `Admin ${authReq.user!.username} revoked ${result.count} sessions for user ${targetUser.username}`,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || undefined
      }
    });

    return NextResponse.json({
      message: `Revoked ${result.count} sessions for user ${targetUser.username}`,
      revokedCount: result.count
    });

  } catch (error) {
    console.error('Admin revoke sessions error:', error);
    return NextResponse.json(
      { error: 'Failed to revoke sessions' },
      { status: 500 }
    );
  }
}