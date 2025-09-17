import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { POST as logoutHandler } from '../src/app/api/auth/logout/route';
import { NextRequest } from 'next/server';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

describe('🔐 Comprehensive Auth API Tests with JSON Validation', () => {
  beforeEach(async () => {
    // Clean up test data before each test
    await prisma.auditLog.deleteMany();
    await prisma.backupCode.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('📝 Signup Tests', () => {
    it('should signup user with strong password and return correct JSON structure', async () => {
      const signupData = {
        username: 'alice',
        email: 'alice@example.com',
        password: 'Strong@1234'
      };

      const request = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signupData)
      });

      const response = await signupHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(201);
      
      // JSON structure validation
      expect(data).toHaveProperty('user');
      expect(data.user).toHaveProperty('id');
      expect(data.user).toHaveProperty('username');
      expect(data.user).toHaveProperty('email');
      expect(data.user).toHaveProperty('role');
      expect(data.user).toHaveProperty('createdAt');
      
      // Field value validation
      expect(typeof data.user.id).toBe('string');
      expect(data.user.username).toBe('alice');
      expect(data.user.email).toBe('alice@example.com');
      expect(data.user.role).toBe('USER');
      expect(new Date(data.user.createdAt)).toBeInstanceOf(Date);
      
      // Security validation - password should not be returned
      expect(data.user).not.toHaveProperty('password');
    });

    it('should fail signup with weak password and return correct error JSON', async () => {
      const signupData = {
        username: 'alice',
        email: 'alice@example.com',
        password: 'weak'
      };

      const request = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signupData)
      });

      const response = await signupHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(400);
      
      // Error JSON structure validation
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
      expect(data.error.toLowerCase()).toContain('password');
      
      // Should not contain user data on error
      expect(data).not.toHaveProperty('user');
      expect(data).not.toHaveProperty('accessToken');
      expect(data).not.toHaveProperty('refreshToken');
    });

    it('should fail signup with duplicate username and return 409 error', async () => {
      // Create first user
      const firstUser = {
        username: 'alice',
        email: 'alice1@example.com',
        password: 'Strong@1234'
      };

      const firstRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(firstUser)
      });

      await signupHandler(firstRequest as unknown as NextRequest);

      // Try to create duplicate user
      const duplicateUser = {
        username: 'alice',
        email: 'alice2@example.com',
        password: 'Strong@1234'
      };

      const duplicateRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(duplicateUser)
      });

      const response = await signupHandler(duplicateRequest as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(409);
      
      // Error JSON structure validation
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
      expect(data.error.toLowerCase()).toContain('username');
    });
  });

  describe('🔑 Login Tests', () => {
    beforeEach(async () => {
      // Create test user for login tests
      await prisma.user.create({
        data: {
          username: 'alice',
          email: 'alice@example.com',
          password: await bcrypt.hash('Strong@1234', 10),
          role: 'USER'
        }
      });
    });

    it('should login with valid credentials and return complete JSON structure', async () => {
      const loginData = {
        email: 'alice@example.com',
        password: 'Strong@1234'
      };

      const request = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);
      
      // JSON structure validation
      expect(data).toHaveProperty('accessToken');
      expect(data).toHaveProperty('refreshToken');
      expect(data).toHaveProperty('user');
      
      // Access token validation
      expect(typeof data.accessToken).toBe('string');
      expect(data.accessToken.length).toBeGreaterThan(0);
      expect(data.accessToken).toMatch(/^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+$/); // JWT format
      
      // Refresh token validation
      expect(typeof data.refreshToken).toBe('string');
      expect(data.refreshToken.length).toBeGreaterThan(0);
      
      // User object validation
      expect(data.user).toHaveProperty('id');
      expect(data.user).toHaveProperty('username');
      expect(data.user).toHaveProperty('email');
      expect(data.user).toHaveProperty('role');
      expect(typeof data.user.id).toBe('string');
      expect(data.user.username).toBe('alice');
      expect(data.user.email).toBe('alice@example.com');
      expect(data.user.role).toBe('USER');
      
      // Security validation - password should not be returned
      expect(data.user).not.toHaveProperty('password');
      
      // Cookie validation
      const setCookieHeader = response.headers.get('set-cookie');
      expect(setCookieHeader).toBeTruthy();
      expect(setCookieHeader).toContain('refresh_token=');
      expect(setCookieHeader).toContain('HttpOnly');
    });

    it('should fail login with wrong password and return 401 error', async () => {
      const loginData = {
        email: 'alice@example.com',
        password: 'WrongPassword123'
      };

      const request = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(401);
      
      // Error JSON structure validation
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
      expect(data.error.toLowerCase()).toContain('credential');
      
      // Should not contain sensitive data on error
      expect(data).not.toHaveProperty('accessToken');
      expect(data).not.toHaveProperty('refreshToken');
      expect(data).not.toHaveProperty('user');
      
      // Should not set cookies on failed login
      const setCookieHeader = response.headers.get('set-cookie');
      expect(setCookieHeader).toBeFalsy();
    });
  });

  describe('🔄 Refresh Token Tests', () => {
    let validRefreshToken: string;

    beforeEach(async () => {
      // Create test user and get refresh token
      await prisma.user.create({
        data: {
          username: 'alice',
          email: 'alice@example.com',
          password: await bcrypt.hash('Strong@1234', 10),
          role: 'USER'
        }
      });

      const loginData = {
        email: 'alice@example.com',
        password: 'Strong@1234'
      };

      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
      const loginResult = await loginResponse.json();
      validRefreshToken = loginResult.refreshToken;
    });

    it('should refresh token with valid refresh token and return new access token', async () => {
      const request = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Authorization': `Bearer ${validRefreshToken}`,
          'Content-Type': 'application/json' 
        }
      });

      const response = await refreshHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);
      
      // JSON structure validation
      expect(data).toHaveProperty('accessToken');
      expect(typeof data.accessToken).toBe('string');
      expect(data.accessToken.length).toBeGreaterThan(0);
      expect(data.accessToken).toMatch(/^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+$/); // JWT format
      
      // Should not return refresh token in response (only access token)
      expect(data).not.toHaveProperty('refreshToken');
      expect(data).not.toHaveProperty('user');
    });

    it('should fail refresh with invalid token and return 401 error', async () => {
      const request = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Authorization': 'Bearer invalid-token-123',
          'Content-Type': 'application/json' 
        }
      });

      const response = await refreshHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(401);
      
      // Error JSON structure validation
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
      
      // Should not contain tokens on error
      expect(data).not.toHaveProperty('accessToken');
      expect(data).not.toHaveProperty('refreshToken');
    });
  });

  describe('🚪 Logout Tests', () => {
    let validRefreshToken: string;

    beforeEach(async () => {
      // Create test user and get refresh token
      await prisma.user.create({
        data: {
          username: 'alice',
          email: 'alice@example.com',
          password: await bcrypt.hash('Strong@1234', 10),
          role: 'USER'
        }
      });

      const loginData = {
        email: 'alice@example.com',
        password: 'Strong@1234'
      };

      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
      const loginResult = await loginResponse.json();
      validRefreshToken = loginResult.refreshToken;
    });

    it('should logout with valid token and return success JSON', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 
          'Authorization': `Bearer ${validRefreshToken}`,
          'Content-Type': 'application/json' 
        }
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);
      
      // JSON structure validation
      expect(data).toHaveProperty('success');
      expect(data.success).toBe(true);
      expect(typeof data.success).toBe('boolean');
      
      // Should clear cookies
      const setCookieHeader = response.headers.get('set-cookie');
      if (setCookieHeader) {
        expect(setCookieHeader).toContain('refresh_token=');
        expect(setCookieHeader).toContain('Max-Age=0'); // Cookie cleared
      }
    });

    it('should handle logout without token gracefully', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Should return 401 for missing token
      expect(response.status).toBe(401);
      
      // Error JSON structure validation
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
    });
  });

  describe('🔒 Security Validations', () => {
    it('should not expose sensitive information in any response', async () => {
      const signupData = {
        username: 'alice',
        email: 'alice@example.com',
        password: 'Strong@1234'
      };

      const request = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signupData)
      });

      const response = await signupHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Ensure no sensitive data is exposed
      expect(data.user).not.toHaveProperty('password');
      expect(data).not.toHaveProperty('database');
      expect(data).not.toHaveProperty('config');
      expect(data).not.toHaveProperty('env');
      expect(data).not.toHaveProperty('secrets');
    });

    it('should have consistent error message format', async () => {
      const requests = [
        // Weak password
        {
          endpoint: signupHandler,
          data: { username: 'test', email: 'test@example.com', password: 'weak' }
        },
        // Invalid login
        {
          endpoint: loginHandler,
          data: { email: 'nonexistent@example.com', password: 'anything' }
        }
      ];

      for (const { endpoint, data } of requests) {
        const request = new Request('http://localhost:3000/api/auth/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(data)
        });

        const response = await endpoint(request as unknown as NextRequest);
        const responseData = await response.json();

        // All error responses should have consistent structure
        expect(responseData).toHaveProperty('error');
        expect(typeof responseData.error).toBe('string');
        expect(responseData.error.length).toBeGreaterThan(0);
      }
    });
  });
});