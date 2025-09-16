import { NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';
import { authenticate, AuthRequest } from '@/middleware/auth';
import { z } from 'zod';

const updateProfileSchema = z.object({
  name: z.string().min(1).max(100).optional(),
  avatar: z.string().url().optional(),
  phone: z.string().min(10).max(15).optional(),
  bio: z.string().max(500).optional(),
});

export async function PUT(req: NextRequest) {
  const authReq = req as AuthRequest;
  const authError = await authenticate(authReq);
  if (authError) return authError;

  try {
    const body = await req.json();
    const validation = updateProfileSchema.safeParse(body);

    if (!validation.success) {
      return new Response(JSON.stringify({ error: 'Invalid input', details: validation.error }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Check if trying to update another user's profile
    const targetUserId = req.nextUrl.searchParams.get('userId') || authReq.user!.id;
    if (targetUserId !== authReq.user!.id && authReq.user!.role !== 'ADMIN') {
      return new Response(JSON.stringify({ error: 'Forbidden' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    const updatedUser = await prisma.user.update({
      where: { id: targetUserId },
      data: validation.data,
      select: {
        id: true,
        username: true,
        role: true,
        name: true,
        avatar: true,
        phone: true,
        bio: true,
        updatedAt: true
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: authReq.user!.id,
        action: 'PROFILE_UPDATE',
        details: JSON.stringify({
          targetUserId,
          changes: validation.data
        })
      }
    });

    return new Response(JSON.stringify(updatedUser), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });
  } catch (error) {
    if (error.code === 'P2025') {
      return new Response(JSON.stringify({ error: 'User not found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    
    return new Response(JSON.stringify({ error: 'Internal Server Error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}