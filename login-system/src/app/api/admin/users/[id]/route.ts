import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { requireRole, AuthRequest } from '@/middleware/auth';

export async function DELETE(
  req: NextRequest,
  { params }: { params: { id: string } }
) {
  const authReq = req as AuthRequest;
  
  // Check admin role
  const authError = await requireRole('ADMIN')(authReq);
  if (authError) return authError;

  try {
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

    // Prevent self-deletion
    if (authReq.user!.id === userId) {
      return NextResponse.json(
        { error: 'Cannot delete your own account' },
        { status: 400 }
      );
    }

    // Log admin action before deletion
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'ADMIN_DELETE_USER',
        details: `Admin ${authReq.user!.username} deleted user ${targetUser.username} (${targetUser.role})`,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: req.headers.get('user-agent') || undefined
      }
    });

    // Delete user (cascade will handle related records)
    await prisma.user.delete({
      where: { id: userId }
    });

    return NextResponse.json({
      message: `User ${targetUser.username} has been deleted successfully`
    });

  } catch (error) {
    console.error('Admin delete user error:', error);
    return NextResponse.json(
      { error: 'Failed to delete user' },
      { status: 500 }
    );
  }
}