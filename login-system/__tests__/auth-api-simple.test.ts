import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { POST as logoutHandler } from '../src/app/api/auth/logout/route';
import { NextRequest } from 'next/server';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

describe('🔹 Auth API Core Tests', () => {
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

  describe('Signup Tests', () => {
    it('AUTH-001: Valid signup should return 201 Created', async () => {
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

      expect(response.status).toBe(201);
      expect(data.user.id).toBeDefined();
      expect(data.user.username).toBe(signupData.username);
      expect(data.user.email).toBe(signupData.email);
      expect(data.user.password).toBeUndefined(); // Password should not be returned
      expect(data.accessToken).toBeDefined();
      expect(data.refreshToken).toBeDefined();
    });

    it('AUTH-002: Signup with existing username should return 409 Conflict', async () => {
      // Create existing user
      await prisma.user.create({
        data: {
          username: 'existinguser',
          email: 'existing@example.com',
          password: await bcrypt.hash('password123', 10),
          role: 'USER'
        }
      });

      const signupData = {
        username: 'existinguser', // Same username
        email: 'different@example.com',
        password: 'password123'
      };

      const request = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signupData)
      });

      const response = await signupHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(409);
      expect(data.error).toBeDefined();
    });

    it('AUTH-003: Signup with short password should return 400 Bad Request', async () => {
      const signupData = {
        username: 'testuser',
        email: 'test@example.com',
        password: '123' // Too short
      };

      const request = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(signupData)
      });

      const response = await signupHandler(request as unknown as NextRequest);

      expect(response.status).toBe(400);
    });
  });

  describe('Login Tests', () => {
    beforeEach(async () => {
      // Create test user for login tests
      await prisma.user.create({
        data: {
          username: 'loginuser',
          email: 'login@example.com',
          password: await bcrypt.hash('correctpassword', 10),
          role: 'USER'
        }
      });
    });

    it('AUTH-004: Valid credentials should return 200 with tokens', async () => {
      const loginData = {
        email: 'login@example.com',
        password: 'correctpassword'
      };

      const request = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeDefined();
      expect(data.refreshToken).toBeDefined();
      expect(data.user).toBeDefined();
      expect(data.user.email).toBe('login@example.com'); // API returns email, not username
      expect(data.user.password).toBeUndefined();
    });

    it('AUTH-005: Wrong password should return 401 Unauthorized', async () => {
      const loginData = {
        email: 'login@example.com',
        password: 'wrongpassword'
      };

      const request = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toBeDefined();
      expect(data.accessToken).toBeUndefined();
      expect(data.refreshToken).toBeUndefined();
    });

    it('AUTH-006: Non-existent email should return 401 Unauthorized', async () => {
      const loginData = {
        email: 'nonexistent@example.com',
        password: 'anypassword'
      };

      const request = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const response = await loginHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toBeDefined();
      expect(data.accessToken).toBeUndefined();
      expect(data.refreshToken).toBeUndefined();
    });
  });

  describe('Refresh Token Tests', () => {
    let validRefreshToken: string;
    let userId: string;

    beforeEach(async () => {
      // Create test user for refresh token tests
      const user = await prisma.user.create({
        data: {
          username: 'refreshuser',
          email: 'refresh@example.com',
          password: await bcrypt.hash('password123', 10),
          role: 'USER'
        }
      });
      userId = user.id;

      // Login to get valid refresh token
      const loginData = {
        email: 'refresh@example.com',
        password: 'password123'
      };

      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData)
      });

      const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
      
      // Check if login was successful before proceeding
      if (loginResponse.status !== 200) {
        const errorData = await loginResponse.json();
        console.error('Login failed during test setup:', errorData);
        throw new Error(`Login failed with status ${loginResponse.status}`);
      }
      
      const loginResult = await loginResponse.json();
      validRefreshToken = loginResult.refreshToken;
      
      if (!validRefreshToken) {
        throw new Error('No refresh token received from login');
      }
    });

    it('AUTH-007: Valid refresh token should return new access token', async () => {
      const request = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Authorization': `Bearer ${validRefreshToken}`, // Use Authorization header as per API
          'Content-Type': 'application/json' 
        }
      });

      const response = await refreshHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeDefined();
    });

    it('AUTH-008: Invalid refresh token should return 401 Unauthorized', async () => {
      const request = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Authorization': 'Bearer invalid-token-123', // Use Authorization header
          'Content-Type': 'application/json' 
        }
      });

      const response = await refreshHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401); // API returns 401 for invalid tokens
      expect(data.error).toBeDefined();
      expect(data.accessToken).toBeUndefined();
    });
  });

  describe('Logout Tests', () => {
    let validRefreshToken: string;

    beforeEach(async () => {
      // Create user and login to get refresh token
      const user = await prisma.user.create({
        data: {
          username: 'logoutuser',
          email: 'logout@example.com',
          password: await bcrypt.hash('password123', 10),
          role: 'USER'
        }
      });

      const loginData = {
        email: 'logout@example.com',
        password: 'password123'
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

    it('AUTH-009: Valid logout should return success', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 
          'Authorization': `Bearer ${validRefreshToken}`, // Use Authorization header as per API
          'Content-Type': 'application/json' 
        }
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.success).toBe(true); // API returns success field
    });

    it('AUTH-010: Logout with invalid token should return 200 (idempotent)', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 
          'Authorization': 'Bearer invalid-token-123', // Use Authorization header
          'Content-Type': 'application/json' 
        }
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200); // API returns 200 even for invalid tokens (idempotent)
      expect(data.success).toBe(true);
    });

    it('AUTH-011: Logout without Authorization header should return 401', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' } // No Authorization header
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401); // API returns 401 when no token provided
      expect(data.error).toBeDefined();
    });

    it('Should handle logout without Authorization header', async () => {
      const request = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await logoutHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toBeDefined();
    });
  });
});
