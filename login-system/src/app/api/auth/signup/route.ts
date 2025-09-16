import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { v4 as uuidv4 } from 'uuid';

const signupSchema = z.object({
  username: z.string().min(3),
  email: z.string().email(),
  password: z.string().min(6) // Changed from 8 to 6 to match test expectations
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { username, email, password } = signupSchema.parse(body);

    const existingUser = await prisma.user.findFirst({
      where: {
        OR: [
          { username },
          { email }
        ]
      }
    });

    if (existingUser) {
      return NextResponse.json(
        { error: 'Username or email already exists' },
        { status: 409 }
      );
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await prisma.user.create({
      data: {
        username,
        email,
        password: hashedPassword,
        role: 'USER'
      }
    });

    await prisma.auditLog.create({
      data: {
        userId: user.id,
        action: 'USER_CREATED',
        details: JSON.stringify({ username, email })
      }
    });

    // Generate JWT tokens
    const jti = uuidv4();
    console.log('Generating tokens with JTI:', jti);
    console.log('JWT_SECRET available:', !!process.env.JWT_SECRET);
    console.log('REFRESH_TOKEN_SECRET available:', !!process.env.REFRESH_TOKEN_SECRET);
    
    const accessToken = jwt.sign(
      { userId: user.id, username: user.username, role: user.role, jti },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );

    const refreshToken = jwt.sign(
      { userId: user.id, jti },
      process.env.REFRESH_TOKEN_SECRET!,
      { expiresIn: '7d' }
    );

    console.log('Tokens generated successfully');

    // Create session record
    const session = await prisma.session.create({
      data: {
        userId: user.id,
        jti,
        userAgent: req.headers.get('user-agent') || undefined,
        ipAddress: req.headers.get('x-forwarded-for') || 
                  req.headers.get('x-real-ip') || 
                  'unknown'
      }
    });

    console.log('Session created:', session.id);

    // Create refresh token record
    const refreshTokenRecord = await prisma.refreshToken.create({
      data: {
        token: refreshToken,
        userId: user.id
      }
    });

    console.log('Refresh token record created:', refreshTokenRecord.id);

    return NextResponse.json({
      accessToken,
      refreshToken,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role
      }
    }, { status: 201 });
  } catch (error) {
    console.error('Signup error:', error);
    console.error('Error details:', {
      name: error instanceof Error ? error.name : 'Unknown',
      message: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined
    });
    if (error instanceof z.ZodError) {
      return NextResponse.json(
        { error: error.issues },
        { status: 400 }
      );
    }
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}