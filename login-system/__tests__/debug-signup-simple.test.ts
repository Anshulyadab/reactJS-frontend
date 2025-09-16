import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { NextRequest } from 'next/server';

const prisma = new PrismaClient();

describe('Debug Signup Simple', () => {
  beforeEach(async () => {
    await prisma.auditLog.deleteMany();
    await prisma.backupCode.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('Debug signup response', async () => {
    const signupData = {
      username: 'newuser',
      email: 'newuser@example.com',
      password: 'password123'
    };

    const request = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(signupData)
    });

    const response = await signupHandler(request as unknown as NextRequest);
    const data = await response.json();

    console.log('Response status:', response.status);
    console.log('Response data:', JSON.stringify(data, null, 2));
    
    expect(response.status).toBe(201);
  });
});