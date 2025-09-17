import { NextRequest } from 'next/server';
import jwt from 'jsonwebtoken';
import '@types/jsonwebtoken';
import { PrismaClient } from '../../node_modules/.prisma/client-test';

const prisma = new PrismaClient();

export interface AuthRequest extends NextRequest {
  user?: {
    id: string;
    username: string;
    email: string;
    role: string;
  };
}

export async function authenticate(req: AuthRequest): Promise<Response | null> {
  const authHeader = req.headers.get('authorization');
  
  if (!authHeader?.startsWith('Bearer ')) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const token = authHeader.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, process.env.ACCESS_SECRET!) as {
      id: string;
      username: string;
      role: string;
    };

    const user = await prisma.user.findUnique({
      where: { id: decoded.id },
      select: { id: true, username: true, role: true }
    });

    if (!user) {
      return new Response(JSON.stringify({ error: 'User not found' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    req.user = { ...user, email: '' }; // Add empty email since it's not in test schema
    return null;
  } catch (error) {
    return new Response(JSON.stringify({ error: 'Invalid token' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' }
    });
  }
}

export function requireRole(role: string) {
  return async function(req: AuthRequest): Promise<Response | null> {
    // First authenticate the user
    const authError = await authenticate(req);
    if (authError) return authError;

    // Check if user has required role
    if (req.user?.role !== role) {
      return new Response(JSON.stringify({ error: 'Forbidden: Insufficient permissions' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    return null;
  };
}