import { NextRequest, NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { v4 as uuidv4 } from 'uuid';
import { validatePasswordComplexity, addPasswordToHistory } from '@/lib/password-policy';

const signupSchema = z.object({
  username: z.string().min(3),
  email: z.string().email(),
  password: z.string().min(8) // Enforcing stronger password policy
});

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { username, email, password } = signupSchema.parse(body);

    // Validate password complexity
    const passwordValidation = validatePasswordComplexity(password);
    if (!passwordValidation.isValid) {
      return NextResponse.json(
        { error: 'Password does not meet complexity requirements', details: passwordValidation.errors },
        { status: 400 }
      );
    }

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

    // Add password to history for new user
    await addPasswordToHistory(user.id, hashedPassword);

    await prisma.auditLog.create({
      data: {
        userId: user.id,
        action: 'USER_CREATED',
        details: JSON.stringify({ username, email })
      }
    });

    // Generate JWT tokens
    const jti = uuidv4();
    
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

    // Create refresh token record
    const refreshTokenRecord = await prisma.refreshToken.create({
      data: {
        token: refreshToken,
        userId: user.id
      }
    });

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