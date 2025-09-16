import { NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';
import { authenticate, AuthRequest } from '@/middleware/auth';

export async function GET(req: NextRequest) {
  const authReq = req as AuthRequest;
  const authError = await authenticate(authReq);
  if (authError) return authError;

  try {
    const user = await prisma.user.findUnique({
      where: { id: authReq.user!.id },
      select: {
        id: true,
        username: true,
        role: true,
        name: true,
        avatar: true,
        phone: true,
        bio: true,
        createdAt: true,
        updatedAt: true
      }
    });

    return new Response(JSON.stringify(user), {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });
  } catch (error) {
    return new Response(JSON.stringify({ error: 'Internal Server Error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}