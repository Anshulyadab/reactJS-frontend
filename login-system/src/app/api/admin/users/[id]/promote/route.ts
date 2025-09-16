import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { requireRole, AuthRequest } from '@/middleware/auth';
import { z } from 'zod';

const promoteSchema = z.object({
  role: z.enum(['USER', 'ADMIN'])
});

export async function PUT(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  const authReq = req as AuthRequest;
  
  // Check admin role
  const authError = await requireRole('ADMIN')(authReq);
  if (authError) return authError;

  try {
    const body = await req.json();
    const { role } = promoteSchema.parse(body);
    const userId = params.id;

    // Check if target user exists
    const targetUser = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, username: true, role: true }
    });

    if (!targetUser) {
      return NextResponse.json(
        { error: 'User not found' },
        { status: 404 }
      );
    }

    // Prevent self-demotion from admin
    if (authReq.user!.id === userId && role === 'USER') {
      return NextResponse.json(
        { error: 'Cannot demote yourself from admin role' },
        { status: 400 }
      );
    }

    // Update user role
    const updatedUser = await prisma.user.update({
      where: { id: userId },
      data: { role },
      select: {
        id: true,
        username: true,
        email: true,
        role: true,
        updatedAt: true
      }
    });

    // Log admin action
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'ADMIN_PROMOTE_USER',
        details: `Admin ${authReq.user!.username} changed role of ${targetUser.username} from ${targetUser.role} to ${role}`,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || undefined
      }
    });

    return NextResponse.json({
      message: `User ${targetUser.username} role updated to ${role}`,
      user: updatedUser
    });

  } catch (error) {
    if (error instanceof z.ZodError) {
      return NextResponse.json(
        { error: 'Invalid request data', details: error.errors },
        { status: 400 }
      );
    }

    console.error('Admin promote user error:', error);
    return NextResponse.json(
      { error: 'Failed to update user role' },
      { status: 500 }
    );
  }
}