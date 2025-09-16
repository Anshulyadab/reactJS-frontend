import { NextRequest } from 'next/server';
import { POST } from '../src/app/api/auth/signup/route';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

describe('🔍 Debug Signup API', () => {
  beforeEach(async () => {
    // Clean up test data
    await prisma.refreshToken.deleteMany();
    await prisma.session.deleteMany();
    await prisma.auditLog.deleteMany();
    await prisma.user.deleteMany();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it('Should debug signup with detailed error logging', async () => {
    console.log('Starting signup test...');
    console.log('Environment:', process.env.NODE_ENV);
    console.log('Database URL:', process.env.DATABASE_URL);
    console.log('JWT_SECRET available:', !!process.env.JWT_SECRET);
    console.log('REFRESH_TOKEN_SECRET available:', !!process.env.REFRESH_TOKEN_SECRET);

    const requestBody = {
      username: 'testuser',
      email: 'test@example.com',
      password: 'password123'
    };

    console.log('Request body:', requestBody);

    const request = new NextRequest('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(requestBody),
    });

    try {
      console.log('Calling signup handler...');
      const response = await POST(request);
      console.log('Response status:', response.status);
      
      let responseData;
      try {
        responseData = await response.json();
        console.log('Response data:', JSON.stringify(responseData, null, 2));
      } catch (jsonError) {
        console.error('Failed to parse JSON response:', jsonError);
        const responseText = await response.text();
        console.log('Response text:', responseText);
      }

      // Check if user was created despite the error
      const user = await prisma.user.findUnique({
        where: { email: 'test@example.com' }
      });
      console.log('User created in database:', !!user);
      if (user) {
        console.log('User data:', {
          id: user.id,
          username: user.username,
          email: user.email,
          role: user.role
        });
      }

    } catch (error) {
      console.error('Test error:', error);
      console.error('Error stack:', error instanceof Error ? error.stack : 'No stack trace available');
    }
  });
});