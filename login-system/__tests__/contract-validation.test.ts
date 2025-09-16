/**
 * API Contract Tests (Validation Layer)
 * Tests input validation, error handling, and API contract compliance
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

describe('🔹 Category 8: API Contract Tests (Validation Layer)', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('VAL-001: Username Validation', () => {
    it('should reject username with spaces', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'user name',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
      expect(data.error.toLowerCase()).toContain('space');
    });

    it('should reject username with special characters', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'user@#$%',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
    });

    it('should reject username too short (< 3 chars)', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'ab',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
      expect(data.error.toLowerCase()).toContain('length');
    });

    it('should reject username too long (> 30 chars)', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'a'.repeat(31),
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
      expect(data.error.toLowerCase()).toContain('length');
    });
  });

  describe('VAL-003: Password Validation', () => {
    it('should reject password with only letters', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@example.com',
          password: 'onlyletters'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('password');
      expect(data.error.toLowerCase()).toMatch(/number|symbol|digit/);
    });

    it('should reject password longer than 72 characters (bcrypt limitation)', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@example.com',
          password: 'A'.repeat(73) + '1!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('password');
      expect(data.error.toLowerCase()).toContain('long');
    });

    it('should reject password too short (< 8 chars)', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@example.com',
          password: 'Pass1!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('password');
      expect(data.error.toLowerCase()).toContain('length');
    });
  });

  describe('VAL-005: Request Body Validation', () => {
    it('should reject empty JSON body', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {}
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('required');
    });

    it('should reject missing username field', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
      expect(data.error).toContain('required');
    });

    it('should reject missing email field', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('email');
      expect(data.error).toContain('required');
    });

    it('should reject missing password field', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@example.com'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('password');
      expect(data.error).toContain('required');
    });
  });

  describe('VAL-006: Invalid JSON Handling', () => {
    it('should handle malformed JSON gracefully', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' }
      });

      // Simulate malformed JSON by overriding the body property
      Object.defineProperty(req, 'body', {
        get: () => {
          throw new SyntaxError('Unexpected token } in JSON');
        },
        configurable: true
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error.toLowerCase()).toMatch(/json|syntax|invalid/);
    });
  });

  describe('VAL-007: Email Format Validation', () => {
    it('should reject invalid email format', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'notanemail',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('email');
      expect(data.error.toLowerCase()).toMatch(/format|valid|invalid/);
    });

    it('should reject email without @ symbol', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'testexample.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('email');
    });

    it('should reject email without domain', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('email');
    });
  });

  describe('VAL-008: Content-Type Validation', () => {
    it('should reject non-JSON content type', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: { username: 'test', password: 'test' }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error.toLowerCase()).toMatch(/content-type|json/);
    });

    it('should reject missing content-type header', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        body: {
          username: 'testuser',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error.toLowerCase()).toMatch(/content-type|json/);
    });
  });

  describe('Login Endpoint Validation', () => {
    beforeEach(async () => {
      // Create a test user for login tests
      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'logintest',
          email: 'login@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(signupReq as unknown as NextRequest);
    });

    it('should reject login with invalid username format', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'user name',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('username');
    });

    it('should reject login with empty credentials', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {}
      });

      await loginHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const data = JSON.parse(res._getData());
      expect(data.error).toContain('required');
    });
  });
});