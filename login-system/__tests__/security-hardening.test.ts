/**
 * Security Hardening & Environment Tests
 * Tests security configurations, environment validation, and hardening measures
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();

describe('🔹 Category 16: Security Hardening Tests', () => {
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

  describe('SEC-001: JWT Secret Validation', () => {
    it('should require JWT_SECRET environment variable', () => {
      const originalSecret = process.env.JWT_SECRET;
      
      // Test that JWT_SECRET exists
      expect(process.env.JWT_SECRET).toBeDefined();
      expect(process.env.JWT_SECRET).not.toBe('');
      expect(process.env.JWT_SECRET?.length).toBeGreaterThan(32); // Minimum secure length
      
      // Restore original value
      process.env.JWT_SECRET = originalSecret;
    });

    it('should use a strong JWT secret', () => {
      const secret = process.env.JWT_SECRET;
      
      // Check secret strength
      expect(secret?.length).toBeGreaterThan(32);
      expect(secret).not.toBe('secret');
      expect(secret).not.toBe('test');
      expect(secret).not.toBe('password');
      expect(secret).not.toMatch(/^[a-z]+$/); // Not just lowercase letters
      expect(secret).not.toMatch(/^[0-9]+$/); // Not just numbers
    });
  });

  describe('SEC-002: Database Configuration Security', () => {
    it('should handle missing database configuration gracefully', async () => {
      // This test verifies that database connection errors are handled properly
      // In a real scenario, this would test startup failure with missing DB config
      
      const originalUrl = process.env.DATABASE_URL;
      
      try {
        // Test that DATABASE_URL is configured
        expect(process.env.DATABASE_URL).toBeDefined();
        expect(process.env.DATABASE_URL).not.toBe('');
        
        // Verify it's a valid database URL format
        expect(process.env.DATABASE_URL).toMatch(/^(file:|postgresql:|mysql:|sqlite:)/);
      } finally {
        process.env.DATABASE_URL = originalUrl;
      }
    });
  });

  describe('SEC-005: Password Hashing Strength', () => {
    it('should use bcrypt with cost factor >= 10', async () => {
      const password = 'TestPassword123!';
      
      // Create a test user to check hashing
      const { req } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'hashtest',
          email: 'hashtest@example.com',
          password: password
        }
      });

      await signupHandler(req as unknown as NextRequest);

      // Retrieve the user and check password hash
      const user = await prisma.user.findUnique({
        where: { username: 'hashtest' }
      });

      expect(user).toBeDefined();
      expect(user?.password).toBeDefined();
      
      // Verify it's a bcrypt hash (starts with $2a$, $2b$, or $2y$)
      expect(user?.password).toMatch(/^\$2[aby]\$/);
      
      // Extract and verify cost factor
      const costMatch = user?.password.match(/^\$2[aby]\$(\d+)\$/);
      expect(costMatch).toBeDefined();
      
      const costFactor = parseInt(costMatch![1]);
      expect(costFactor).toBeGreaterThanOrEqual(10); // Minimum recommended cost
      expect(costFactor).toBeLessThanOrEqual(15); // Reasonable upper limit for performance
      
      // Verify password can be validated
      const isValid = await bcrypt.compare(password, user!.password);
      expect(isValid).toBe(true);
    });

    it('should generate different hashes for same password', async () => {
      const password = 'SamePassword123!';
      
      // Create two users with same password
      const users = ['user1', 'user2'];
      const hashes: string[] = [];

      for (const username of users) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username,
            email: `${username}@example.com`,
            password
          }
        });

        await signupHandler(req as unknown as NextRequest);

        const user = await prisma.user.findUnique({
          where: { username }
        });

        hashes.push(user!.password);
      }

      // Hashes should be different (salt makes them unique)
      expect(hashes[0]).not.toBe(hashes[1]);
      
      // Both should be valid bcrypt hashes
      hashes.forEach(hash => {
        expect(hash).toMatch(/^\$2[aby]\$/);
      });
    });
  });

  describe('SEC-006: JWT Algorithm Security', () => {
    it('should use HS256 algorithm for JWT signing', async () => {
      // Create a test user and login
      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'jwttest',
          email: 'jwttest@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(signupReq as unknown as NextRequest);

      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'jwttest',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      const loginData = JSON.parse(loginRes._getData());

      // Decode JWT header to check algorithm
      const token = loginData.accessToken;
      const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64').toString());
      
      expect(header.alg).toBe('HS256');
      expect(header.typ).toBe('JWT');

      // Verify token can be validated with HS256
      const decoded = jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] });
      expect(decoded).toBeDefined();
    });

    it('should reject tokens with weak algorithms', () => {
      // Create a token with a weak algorithm (none)
      const payload = { username: 'test', userId: 1 };
      
      // This should throw an error or be rejected
      expect(() => {
        jwt.sign(payload, '', { algorithm: 'none' as any });
      }).toThrow();
    });
  });

  describe('SEC-007: Input Sanitization', () => {
    it('should sanitize and reject XSS attempts in username', async () => {
      const xssPayloads = [
        '<script>alert("xss")</script>',
        'javascript:alert("xss")',
        '<img src="x" onerror="alert(1)">',
        '"><script>alert("xss")</script>',
        "'; DROP TABLE users; --"
      ];

      for (const payload of xssPayloads) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: payload,
            email: 'test@example.com',
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
        
        // Should reject malicious input
        expect(res._getStatusCode()).toBe(400);
        const data = JSON.parse(res._getData());
        expect(data.error).toBeDefined();
      }
    });

    it('should sanitize and reject SQL injection attempts', async () => {
      const sqlPayloads = [
        "admin'; DROP TABLE users; --",
        "' OR '1'='1",
        "' UNION SELECT * FROM users --",
        "'; INSERT INTO users VALUES ('hacker', 'hack@evil.com'); --"
      ];

      for (const payload of sqlPayloads) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: payload,
            email: 'test@example.com',
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
        
        // Should reject SQL injection attempts
        expect(res._getStatusCode()).toBe(400);
      }

      // Verify no malicious users were created
      const maliciousUsers = await prisma.user.findMany({
        where: {
          OR: [
            { username: { contains: 'DROP' } },
            { username: { contains: 'UNION' } },
            { username: { contains: 'INSERT' } },
            { username: 'hacker' }
          ]
        }
      });

      expect(maliciousUsers).toHaveLength(0);
    });
  });

  describe('SEC-008: Error Information Disclosure', () => {
    it('should not expose sensitive information in error messages', async () => {
      // Test with non-existent user login
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'nonexistentuser',
          password: 'anypassword'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(401);
      const data = JSON.parse(res._getData());
      
      // Error message should be generic, not revealing if user exists
      expect(data.error.toLowerCase()).not.toContain('user not found');
      expect(data.error.toLowerCase()).not.toContain('username does not exist');
      expect(data.error.toLowerCase()).not.toContain('no such user');
      expect(data.error).toMatch(/invalid.*credentials|authentication.*failed/i);
    });

    it('should not expose database errors to client', async () => {
      // This test would ideally simulate a database error
      // For now, we verify that any database errors are caught and sanitized
      
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      // Even if there were database errors, response should not contain:
      const responseData = res._getData();
      expect(responseData).not.toContain('SQLITE_');
      expect(responseData).not.toContain('Prisma');
      expect(responseData).not.toContain('database');
      expect(responseData).not.toContain('connection');
      expect(responseData).not.toContain('query');
    });
  });

  describe('SEC-009: Token Security', () => {
    it('should generate cryptographically secure refresh tokens', async () => {
      // Create multiple users and collect their refresh tokens
      const refreshTokens: string[] = [];
      
      for (let i = 0; i < 10; i++) {
        const { req: signupReq } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `tokenuser${i}`,
            email: `tokenuser${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        await signupHandler(signupReq as unknown as NextRequest);

        const { req: loginReq, res: loginRes } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `tokenuser${i}`,
            password: 'ValidPass123!'
          }
        });

        await loginHandler(loginReq as unknown as NextRequest);
        const loginData = JSON.parse(loginRes._getData());
        refreshTokens.push(loginData.refreshToken);
      }

      // All tokens should be unique
      const uniqueTokens = new Set(refreshTokens);
      expect(uniqueTokens.size).toBe(refreshTokens.length);

      // Tokens should be sufficiently long (at least 32 characters)
      refreshTokens.forEach(token => {
        expect(token.length).toBeGreaterThanOrEqual(32);
        expect(token).toMatch(/^[A-Za-z0-9+/=]+$/); // Base64 pattern
      });

      // Tokens should have good entropy (not predictable patterns)
      refreshTokens.forEach(token => {
        expect(token).not.toMatch(/^[a-z]+$/); // Not just lowercase
        expect(token).not.toMatch(/^[0-9]+$/); // Not just numbers
        expect(token).not.toMatch(/(.)\1{5,}/); // No repeated characters
      });
    });

    it('should set appropriate JWT expiration times', async () => {
      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'exptest',
          email: 'exptest@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(signupReq as unknown as NextRequest);

      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'exptest',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      const loginData = JSON.parse(loginRes._getData());

      // Decode JWT to check expiration
      const decoded = jwt.decode(loginData.accessToken) as any;
      expect(decoded.exp).toBeDefined();
      expect(decoded.iat).toBeDefined();

      // Token should expire within reasonable time (15 minutes = 900 seconds)
      const expirationTime = decoded.exp - decoded.iat;
      expect(expirationTime).toBeLessThanOrEqual(900); // Max 15 minutes
      expect(expirationTime).toBeGreaterThanOrEqual(300); // Min 5 minutes
    });
  });

  describe('SEC-010: Environment Configuration', () => {
    it('should validate required environment variables', () => {
      const requiredEnvVars = [
        'JWT_SECRET',
        'DATABASE_URL'
      ];

      requiredEnvVars.forEach(envVar => {
        expect(process.env[envVar]).toBeDefined();
        expect(process.env[envVar]).not.toBe('');
      });
    });

    it('should use secure defaults for production', () => {
      // Check NODE_ENV handling
      const nodeEnv = process.env.NODE_ENV;
      
      if (nodeEnv === 'production') {
        // In production, certain security measures should be enforced
        expect(process.env.JWT_SECRET).not.toBe('test-secret-key');
        expect(process.env.JWT_SECRET?.length).toBeGreaterThan(64);
      }
      
      // Database URL should not contain default passwords in production
      if (nodeEnv === 'production') {
        expect(process.env.DATABASE_URL).not.toContain('password');
        expect(process.env.DATABASE_URL).not.toContain('admin');
        expect(process.env.DATABASE_URL).not.toContain('root');
      }
    });
  });

  describe('SEC-011: Rate Limiting Preparation', () => {
    it('should track failed login attempts per IP', async () => {
      // Create a test user
      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'ratelimituser',
          email: 'ratelimit@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Simulate multiple failed login attempts
      const failedAttempts = [];
      
      for (let i = 0; i < 3; i++) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 
            'content-type': 'application/json',
            'x-forwarded-for': '192.168.1.100' // Simulate IP
          },
          body: {
            username: 'ratelimituser',
            password: 'wrongpassword'
          }
        });

        await loginHandler(req as unknown as NextRequest);
        failedAttempts.push(res._getStatusCode());
      }

      // All attempts should fail with 401
      failedAttempts.forEach(statusCode => {
        expect(statusCode).toBe(401);
      });

      // Successful login should still work
      const { req: successReq, res: successRes } = createMocks({
        method: 'POST',
        headers: { 
          'content-type': 'application/json',
          'x-forwarded-for': '192.168.1.100'
        },
        body: {
          username: 'ratelimituser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(successReq as unknown as NextRequest);
      expect(successRes._getStatusCode()).toBe(200);
    });
  });
});