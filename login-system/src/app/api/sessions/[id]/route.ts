import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { authenticate, AuthRequest } from '@/middleware/auth';

export async function DELETE(
  request: NextRequest,
  { params }: { params: { id: string } }
) {
  const authReq = request as AuthRequest;
  const authError = await authenticate(authReq);
  if (authError) return authError;

  try {
    const userId = authReq.user!.id;
    const sessionId = params.id;

    // Check if session exists and belongs to the user
    const session = await prisma.session.findFirst({
      where: {
        id: sessionId,
        userId,
        revoked: false
      }
    });

    if (!session) {
      return NextResponse.json(
        { error: 'Session not found' },
        { status: 404 }
      );
    }

    // Since we don't use jti in our auth system, we'll skip this check
    // Users can revoke any session including their current one

    // Revoke the session
    await prisma.session.update({
      where: { id: sessionId },
      data: { 
        revoked: true,
        revokedAt: new Date()
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'SESSION_REVOKED',
        details: `Revoked session ${sessionId}`,
        ipAddress: (request.headers.get('x-forwarded-for')?.split(',')[0].trim()) ||
                  request.headers.get('x-real-ip') || 
                  'unknown',
        userAgent: request.headers.get('user-agent') || 'unknown'
      }
    });

    return NextResponse.json({
      message: 'Session revoked successfully'
    });

  } catch (error) {
    console.error('Session revocation error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}