import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { NextRequest } from 'next/server';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

describe('🔍 Debug Login API', () => {
  beforeEach(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany();
    await prisma.backupCode.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('Should debug login with detailed error logging', async () => {
    console.log('Environment variables:');
    console.log('DATABASE_URL:', process.env.DATABASE_URL);
    console.log('JWT_SECRET:', process.env.JWT_SECRET ? 'SET' : 'NOT SET');
    console.log('REFRESH_TOKEN_SECRET:', process.env.REFRESH_TOKEN_SECRET ? 'SET' : 'NOT SET');

    // Create test user
    const hashedPassword = await bcrypt.hash('testpassword123', 10);
    console.log('Hashed password created:', hashedPassword ? 'YES' : 'NO');

    const user = await prisma.user.create({
      data: {
        username: 'debuguser',
        email: 'debug@example.com',
        password: hashedPassword,
        role: 'USER'
      }
    });
    console.log('User created with ID:', user.id);

    // Test login
    const loginData = {
      email: 'debug@example.com',
      password: 'testpassword123'
    };

    const request = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(loginData)
    });

    console.log('Making login request...');
    
    try {
      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      console.log('Response status:', response.status);
      console.log('Response data:', JSON.stringify(data, null, 2));
    } catch (error) {
      console.error('Login handler threw an error:', error);
      console.error('Error stack:', error instanceof Error ? error.stack : 'No stack trace');
    }

    // Don't fail the test, just log everything
    expect(true).toBe(true);
  });
});
