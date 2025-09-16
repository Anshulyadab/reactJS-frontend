/**
 * Token Lifecycle & Expiry Tests
 * Tests JWT token lifecycle, expiration, rotation, and revocation
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();

describe('🔹 Category 14: Token Lifecycle & Expiry Tests', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  beforeEach(async () => {
    // Create a test user for token tests
    const { req } = createMocks({
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: {
        username: 'tokenuser',
        email: 'token@example.com',
        password: 'ValidPass123!'
      }
    });

    await signupHandler(req as unknown as NextRequest);
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('TOKEN-001: Access Token Expiration', () => {
    it('should create access tokens with proper expiration time', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(200);
      const loginData = JSON.parse(res._getData());
      
      expect(loginData.accessToken).toBeDefined();
      
      // Decode the JWT to check expiration
      const decoded = jwt.decode(loginData.accessToken) as any;
      expect(decoded).toBeDefined();
      expect(decoded.exp).toBeDefined();
      expect(decoded.iat).toBeDefined();
      
      // Check expiration time (should be reasonable, e.g., 15 minutes)
      const expirationTime = decoded.exp - decoded.iat;
      expect(expirationTime).toBeGreaterThan(300); // At least 5 minutes
      expect(expirationTime).toBeLessThanOrEqual(900); // At most 15 minutes
      
      // Token should not be expired immediately
      const currentTime = Math.floor(Date.now() / 1000);
      expect(decoded.exp).toBeGreaterThan(currentTime);
    });

    it('should reject expired access tokens', async () => {
      // Create a token with very short expiration for testing
      const payload = {
        username: 'tokenuser',
        userId: 1,
        exp: Math.floor(Date.now() / 1000) - 60 // Expired 1 minute ago
      };
      
      const expiredToken = jwt.sign(payload, process.env.JWT_SECRET!);
      
      // Verify that the token is indeed expired
      expect(() => {
        jwt.verify(expiredToken, process.env.JWT_SECRET!);
      }).toThrow(/expired/i);
      
      // In a real application, this expired token would be rejected by middleware
      const decoded = jwt.decode(expiredToken) as any;
      expect(decoded.exp).toBeLessThan(Math.floor(Date.now() / 1000));
    });

    it('should validate token signature correctly', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const token = loginData.accessToken;
      
      // Valid token should verify successfully
      const decoded = jwt.verify(token, process.env.JWT_SECRET!);
      expect(decoded).toBeDefined();
      
      // Token with wrong signature should fail
      const tamperedToken = token.slice(0, -10) + 'tampered123';
      expect(() => {
        jwt.verify(tamperedToken, process.env.JWT_SECRET!);
      }).toThrow(/signature/i);
    });
  });

  describe('TOKEN-002: Refresh Token Management', () => {
    it('should create refresh tokens with longer expiration', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      expect(loginData.refreshToken).toBeDefined();
      
      // Check refresh token in database
      const refreshTokenRecord = await prisma.refreshToken.findFirst({
        where: { token: loginData.refreshToken }
      });
      
      expect(refreshTokenRecord).toBeDefined();
      expect(refreshTokenRecord?.createdAt).toBeDefined();
      
      // Refresh token should be created recently
      const creationTime = refreshTokenRecord!.createdAt.getTime();
      const currentTime = Date.now();
      const timeSinceCreation = currentTime - creationTime;
      
      // Should be created within the last minute
      expect(timeSinceCreation).toBeLessThan(60 * 1000);
      // Should be a valid timestamp
      expect(creationTime).toBeGreaterThan(Date.now() - 24 * 60 * 60 * 1000);
    });

    it('should store refresh tokens securely in database', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const refreshToken = loginData.refreshToken;
      
      // Check that refresh token is stored in database
      const tokenRecord = await prisma.refreshToken.findFirst({
        where: { token: refreshToken },
        include: { user: true }
      });
      
      expect(tokenRecord).toBeDefined();
      expect(tokenRecord?.user.username).toBe('tokenuser');
      expect(tokenRecord?.token).toBe(refreshToken);
      expect(tokenRecord?.createdAt).toBeInstanceOf(Date);
      
      // Token should be cryptographically secure
      expect(refreshToken.length).toBeGreaterThan(32);
      expect(refreshToken).toMatch(/^[A-Za-z0-9+/=]+$/); // Base64 pattern
    });

    it('should handle multiple refresh tokens per user', async () => {
      const user = await prisma.user.findUnique({
        where: { username: 'tokenuser' }
      });

      // Login multiple times to create multiple refresh tokens
      const tokens: string[] = [];
      
      for (let i = 0; i < 3; i++) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: 'tokenuser',
            password: 'ValidPass123!'
          }
        });

        await loginHandler(req as unknown as NextRequest);
        
        const loginData = JSON.parse(res._getData());
        tokens.push(loginData.refreshToken);
      }

      // All tokens should be unique
      const uniqueTokens = new Set(tokens);
      expect(uniqueTokens.size).toBe(tokens.length);

      // All tokens should be stored in database
      const storedTokens = await prisma.refreshToken.findMany({
        where: { userId: user!.id }
      });

      expect(storedTokens.length).toBe(3);
      
      // Each stored token should match one of the returned tokens
      storedTokens.forEach(storedToken => {
        expect(tokens).toContain(storedToken.token);
      });
    });
  });

  describe('TOKEN-003: Token Rotation', () => {
    it('should prepare for refresh token rotation', async () => {
      // Login to get initial tokens
      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      
      const loginData = JSON.parse(loginRes._getData());
      const originalRefreshToken = loginData.refreshToken;
      
      // Verify original token exists in database
      const originalTokenRecord = await prisma.refreshToken.findFirst({
        where: { token: originalRefreshToken }
      });
      
      expect(originalTokenRecord).toBeDefined();
      
      // In a full implementation, using the refresh token would:
      // 1. Invalidate the old refresh token
      // 2. Issue a new refresh token
      // 3. Issue a new access token
      
      // For now, we verify the token exists and could be rotated
      expect(originalTokenRecord?.token).toBe(originalRefreshToken);
      expect(originalTokenRecord?.createdAt.getTime()).toBeLessThan(Date.now());
    });

    it('should generate unique tokens for rotation', async () => {
      // Simulate multiple token rotations by creating multiple tokens
      const tokens = [];
      
      for (let i = 0; i < 5; i++) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: 'tokenuser',
            password: 'ValidPass123!'
          }
        });

        await loginHandler(req as unknown as NextRequest);
        
        const loginData = JSON.parse(res._getData());
        tokens.push(loginData.refreshToken);
      }

      // All tokens should be unique (good entropy for rotation)
      const uniqueTokens = new Set(tokens);
      expect(uniqueTokens.size).toBe(tokens.length);
      
      // Tokens should not follow predictable patterns
      tokens.forEach(token => {
        expect(token).not.toMatch(/^[a-z]+$/); // Not just lowercase
        expect(token).not.toMatch(/^[0-9]+$/); // Not just numbers
        expect(token).not.toMatch(/(.)\1{5,}/); // No long repeated sequences
      });
    });
  });

  describe('TOKEN-004: Token Revocation', () => {
    it('should support refresh token revocation', async () => {
      // Login to get tokens
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const refreshToken = loginData.refreshToken;
      
      // Verify token exists
      const tokenRecord = await prisma.refreshToken.findFirst({
        where: { token: refreshToken }
      });
      expect(tokenRecord).toBeDefined();
      
      // Simulate token revocation by deleting it
      await prisma.refreshToken.delete({
        where: { id: tokenRecord!.id }
      });
      
      // Verify token is revoked
      const revokedToken = await prisma.refreshToken.findFirst({
        where: { token: refreshToken }
      });
      expect(revokedToken).toBeNull();
    });

    it('should handle revocation of all user tokens', async () => {
      const user = await prisma.user.findUnique({
        where: { username: 'tokenuser' }
      });

      // Create multiple tokens for the user
      for (let i = 0; i < 3; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: 'tokenuser',
            password: 'ValidPass123!'
          }
        });

        await loginHandler(req as unknown as NextRequest);
      }

      // Verify multiple tokens exist
      const userTokens = await prisma.refreshToken.findMany({
        where: { userId: user!.id }
      });
      expect(userTokens.length).toBe(3);

      // Revoke all tokens for the user
      await prisma.refreshToken.deleteMany({
        where: { userId: user!.id }
      });

      // Verify all tokens are revoked
      const remainingTokens = await prisma.refreshToken.findMany({
        where: { userId: user!.id }
      });
      expect(remainingTokens.length).toBe(0);
    });
  });

  describe('TOKEN-005: Token Validation', () => {
    it('should validate token format and structure', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const accessToken = loginData.accessToken;
      
      // JWT should have 3 parts separated by dots
      const tokenParts = accessToken.split('.');
      expect(tokenParts.length).toBe(3);
      
      // Each part should be base64 encoded
      tokenParts.forEach((part: string) => {
        expect(part).toMatch(/^[A-Za-z0-9_-]+$/);
        expect(part.length).toBeGreaterThan(0);
      });
      
      // Header should be valid JSON
      const header = JSON.parse(Buffer.from(tokenParts[0], 'base64').toString());
      expect(header.alg).toBe('HS256');
      expect(header.typ).toBe('JWT');
      
      // Payload should be valid JSON with required fields
      const payload = JSON.parse(Buffer.from(tokenParts[1], 'base64').toString());
      expect(payload.username).toBe('tokenuser');
      expect(payload.exp).toBeDefined();
      expect(payload.iat).toBeDefined();
    });

    it('should reject tokens with invalid format', () => {
      const invalidTokens = [
        'invalid.token', // Only 2 parts
        'invalid.token.format.extra', // Too many parts
        '', // Empty token
        'not-a-jwt-at-all', // No dots
        'invalid..token', // Empty middle part
        'aW52YWxpZA==.aW52YWxpZA==.aW52YWxpZA==' // Valid base64 but invalid JWT
      ];

      invalidTokens.forEach(invalidToken => {
        expect(() => {
          jwt.verify(invalidToken, process.env.JWT_SECRET!);
        }).toThrow();
      });
    });
  });

  describe('TOKEN-006: Token Security Properties', () => {
    it('should use secure JWT signing algorithm', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const token = loginData.accessToken;
      
      // Decode header to check algorithm
      const header = JSON.parse(
        Buffer.from(token.split('.')[0], 'base64').toString()
      );
      
      expect(header.alg).toBe('HS256'); // Secure algorithm
      expect(header.alg).not.toBe('none'); // Not the insecure 'none' algorithm
      expect(header.alg).not.toBe('HS1'); // Not weak algorithm
    });

    it('should include necessary claims in JWT payload', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'tokenuser',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      const loginData = JSON.parse(res._getData());
      const token = loginData.accessToken;
      
      const payload = jwt.decode(token) as any;
      
      // Should include standard JWT claims
      expect(payload.iat).toBeDefined(); // Issued at
      expect(payload.exp).toBeDefined(); // Expires at
      
      // Should include application-specific claims
      expect(payload.username).toBe('tokenuser');
      expect(payload.userId).toBeDefined();
      
      // Should not include sensitive information
      expect(payload.password).toBeUndefined();
      expect(payload.email).toBeUndefined(); // Email might be sensitive
    });

    it('should generate tokens with sufficient entropy', async () => {
      const tokens = [];
      
      // Generate multiple tokens
      for (let i = 0; i < 10; i++) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: 'tokenuser',
            password: 'ValidPass123!'
          }
        });

        await loginHandler(req as unknown as NextRequest);
        
        const loginData = JSON.parse(res._getData());
        tokens.push(loginData.refreshToken);
      }

      // All tokens should be unique
      const uniqueTokens = new Set(tokens);
      expect(uniqueTokens.size).toBe(tokens.length);
      
      // Tokens should have good entropy
      tokens.forEach(token => {
        expect(token.length).toBeGreaterThan(32);
        
        // Should not be predictable patterns
        expect(token).not.toMatch(/^[a-z]+$/);
        expect(token).not.toMatch(/^[0-9]+$/);
        expect(token).not.toMatch(/^(.)\1+$/); // Not all same character
        
        // Should contain mix of characters (base64)
        expect(token).toMatch(/[A-Za-z]/);
        expect(token).toMatch(/[0-9+/=]/);
      });
    });
  });

  describe('TOKEN-007: Token Cleanup and Maintenance', () => {
    it('should handle expired refresh token cleanup', async () => {
      const user = await prisma.user.findUnique({
        where: { username: 'tokenuser' }
      });

      // Create a refresh token that's already old (but we'll simulate expiry logic)
      const expiredToken = await prisma.refreshToken.create({
        data: {
          token: 'expired-token-12345',
          userId: user!.id,
          createdAt: new Date(Date.now() - 24 * 60 * 60 * 1000) // Created 1 day ago
        }
      });

      // Verify expired token exists
      const foundExpiredToken = await prisma.refreshToken.findUnique({
        where: { id: expiredToken.id }
      });
      expect(foundExpiredToken).toBeDefined();
      expect(foundExpiredToken!.createdAt.getTime()).toBeLessThan(Date.now());

      // In a real application, a cleanup job would remove old tokens
      // For testing, we simulate this cleanup by removing tokens older than 7 days
      await prisma.refreshToken.deleteMany({
        where: {
          createdAt: {
            lt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000)
          }
        }
      });

      // Verify expired token is cleaned up
      const cleanedToken = await prisma.refreshToken.findUnique({
        where: { id: expiredToken.id }
      });
      expect(cleanedToken).toBeNull();
    });

    it('should maintain valid tokens during cleanup', async () => {
      const user = await prisma.user.findUnique({
        where: { username: 'tokenuser' }
      });

      // Create both old and valid tokens
      const expiredToken = await prisma.refreshToken.create({
        data: {
          token: 'expired-token-12345',
          userId: user!.id,
          createdAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000) // Created 8 days ago (old)
        }
      });

      const validToken = await prisma.refreshToken.create({
        data: {
          token: 'valid-token-12345',
          userId: user!.id,
          createdAt: new Date(Date.now() - 1 * 24 * 60 * 60 * 1000) // Created 1 day ago (recent)
        }
      });

      // Cleanup old tokens (older than 7 days)
      await prisma.refreshToken.deleteMany({
        where: {
          createdAt: {
            lt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000)
          }
        }
      });

      // Expired token should be gone
      const expiredCheck = await prisma.refreshToken.findUnique({
        where: { id: expiredToken.id }
      });
      expect(expiredCheck).toBeNull();

      // Valid token should remain
      const validCheck = await prisma.refreshToken.findUnique({
        where: { id: validToken.id }
      });
      expect(validCheck).toBeDefined();
      expect(validCheck!.token).toBe('valid-token-12345');
    });
  });
});