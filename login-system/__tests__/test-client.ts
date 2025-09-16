import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

export interface TestUser {
  id: string;
  username: string;
  email: string;
  role: 'USER' | 'ADMIN';
  accessToken?: string;
  refreshToken?: string;
}

export class TestClient {
  private static instance: TestClient;

  static getInstance(): TestClient {
    if (!TestClient.instance) {
      TestClient.instance = new TestClient();
    }
    return TestClient.instance;
  }

  async clearDatabase(): Promise<void> {
    // Clear in dependency order
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.backupCode.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();
  }

  async createUser(userData: {
    username: string;
    email: string;
    password: string;
    role?: 'USER' | 'ADMIN';
  }): Promise<TestUser> {
    const hashedPassword = await bcrypt.hash(userData.password, 10);
    
    const user = await prisma.user.create({
      data: {
        username: userData.username,
        email: userData.email,
        password: hashedPassword,
        role: userData.role || 'USER'
      }
    });

    return {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role as 'USER' | 'ADMIN'
    };
  }

  async createTestUser(userData: Partial<{
    username: string;
    email: string;
    password: string;
    role: 'USER' | 'ADMIN';
  }> = {}): Promise<TestUser> {
    const defaultUser = {
      username: `testuser_${Date.now()}`,
      email: `test_${Date.now()}@example.com`,
      password: 'TestPassword123!',
      role: 'USER' as 'USER' | 'ADMIN'
    };
    return this.createUser({ ...defaultUser, ...userData });
  }

  async loginUser(credentials: {
    username?: string;
    email?: string;
    password: string;
  }): Promise<TestUser> {
    const { POST: loginHandler } = await import('../src/app/api/auth/login/route');
    
    const { req } = createMocks({
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: {
        username: credentials.username,
        email: credentials.email,
        password: credentials.password
      }
    });

    const response = await loginHandler(req as unknown as NextRequest);
    const data = await response.json();

    if (response.status !== 200) {
      throw new Error(`Login failed: ${data.message || 'Unknown error'}`);
    }

    // Extract refresh token from Set-Cookie header
    const setCookieHeader = response.headers.get('Set-Cookie');
    let refreshToken = '';
    if (setCookieHeader) {
      const refreshTokenMatch = setCookieHeader.match(/refreshToken=([^;]+)/);
      if (refreshTokenMatch) {
        refreshToken = refreshTokenMatch[1];
      }
    }

    return {
      id: data.user.id,
      username: data.user.username,
      email: data.user.email,
      role: data.user.role,
      accessToken: data.accessToken,
      refreshToken
    };
  }

  async get(path: string, options: { headers?: Record<string, string> } = {}) {
    const { NextRequest } = require('next/server');
    const url = `http://localhost:3000${path}`;
    
    // Create a mock request for testing
    const request = new NextRequest(url, {
      method: 'GET',
      headers: options.headers || {}
    });

    try {
      // Route to actual handlers based on path
      if (path === '/api/metrics') {
        const { GET } = require('../src/app/api/metrics/route');
        const response = await GET(request);
        const data = await response.text();
        return {
          status: response.status,
          data,
          headers: Object.fromEntries(response.headers.entries())
        };
      } else if (path === '/api/admin/stats') {
        const { GET } = require('../src/app/api/admin/stats/route');
        const response = await GET(request);
        const data = await response.json();
        return {
          status: response.status,
          data,
          headers: Object.fromEntries(response.headers.entries())
        };
      } else if (path === '/api/v1/user/me') {
        const { GET } = require('../src/app/api/v1/user/me/route');
        const response = await GET(request);
        const data = await response.json();
        return {
          status: response.status,
          data,
          headers: Object.fromEntries(response.headers.entries())
        };
      }
      
      // Default mock response for unhandled paths
      return { 
        status: 404, 
        data: { error: 'Not found' }, 
        headers: { 'x-request-id': 'test-request-id' } 
      };
    } catch (error) {
      return {
        status: 500,
        data: { error: 'Internal server error' },
        headers: { 'x-request-id': 'test-request-id' }
      };
    }
  }

  async post(path: string, data: any, options: { headers?: Record<string, string> } = {}) {
    const { NextRequest } = require('next/server');
    const url = `http://localhost:3000${path}`;
    
    // Create a mock request for testing
    const request = new NextRequest(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...options.headers
      },
      body: JSON.stringify(data)
    });

    try {
      // Route to actual handlers based on path
      if (path === '/api/auth/login') {
        const { POST } = require('../src/app/api/auth/login/route');
        const response = await POST(request);
        const responseData = await response.json();
        return {
          status: response.status,
          data: responseData,
          headers: Object.fromEntries(response.headers.entries())
        };
      } else if (path === '/api/auth/signup') {
        const { POST } = require('../src/app/api/auth/signup/route');
        const response = await POST(request);
        const responseData = await response.json();
        return {
          status: response.status,
          data: responseData,
          headers: Object.fromEntries(response.headers.entries())
        };
      } else if (path === '/api/auth/refresh') {
        const { POST } = require('../src/app/api/auth/refresh/route');
        const response = await POST(request);
        const responseData = await response.json();
        return {
          status: response.status,
          data: responseData,
          headers: Object.fromEntries(response.headers.entries())
        };
      }
      
      // Default mock response for unhandled paths
      return { 
        status: 404, 
        data: { error: 'Not found' }, 
        headers: { 'x-request-id': 'test-request-id' } 
      };
    } catch (error) {
      return {
        status: 500,
        data: { error: 'Internal server error' },
        headers: { 'x-request-id': 'test-request-id' }
      };
    }
  }

  async makeRequest(options: {
    method: 'GET' | 'POST' | 'PUT' | 'DELETE';
    url: string;
    headers?: Record<string, string>;
    body?: any;
    cookies?: Record<string, string>;
  }): Promise<Response> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      ...options.headers
    };

    // Add cookies to headers
    if (options.cookies) {
      const cookieString = Object.entries(options.cookies)
        .map(([key, value]) => `${key}=${value}`)
        .join('; ');
      headers.cookie = cookieString;
    }

    const { req } = createMocks({
      method: options.method,
      url: options.url,
      headers,
      body: options.body
    });

    // Mock fetch for the request
    const mockResponse = new Response(
      options.body ? JSON.stringify(options.body) : null,
      {
        status: 200,
        headers: new Headers(headers)
      }
    );

    return mockResponse;
  }

  async makeAuthenticatedRequest(options: {
    method: 'GET' | 'POST' | 'PUT' | 'DELETE';
    url: string;
    accessToken: string;
    body?: any;
    cookies?: Record<string, string>;
  }): Promise<Response> {
    return this.makeRequest({
      ...options,
      headers: {
        Authorization: `Bearer ${options.accessToken}`,
        ...options.headers
      }
    });
  }

  generateJWT(payload: {
    id: string;
    username: string;
    role: string;
    jti?: string;
  }, options?: { expiresIn?: string }): string {
    return jwt.sign(
      {
        ...payload,
        jti: payload.jti || 'test-jti'
      },
      process.env.JWT_SECRET!,
      { expiresIn: options?.expiresIn || '15m' }
    );
  }

  async createSession(userId: string, jti: string): Promise<void> {
    await prisma.session.create({
      data: {
        userId,
        jti,
        userAgent: 'Test Browser',
        ipAddress: '127.0.0.1'
      }
    });
  }

  async createRefreshToken(userId: string, token: string): Promise<void> {
    await prisma.refreshToken.create({
      data: {
        userId,
        token,
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000) // 7 days
      }
    });
  }

  async disconnect(): Promise<void> {
    await prisma.$disconnect();
  }
}

// Export singleton instance
export const testClient = TestClient.getInstance();