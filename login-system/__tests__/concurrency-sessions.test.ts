/**
 * Concurrency & Session Tests
 * Tests concurrent operations, session isolation, and race conditions
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { POST as logoutHandler } from '../src/app/api/auth/logout/route';
import { PrismaClient } from '@prisma/client';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();
const JWT_SECRET = process.env.JWT_SECRET || 'test-secret-key';

describe('🔹 Category 9: Concurrency & Session Tests', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    await prisma.user.deleteMany({});
    await prisma.$disconnect();
  });

  describe('CON-001: Concurrent User Login', () => {
    it('should allow two different users to login simultaneously without conflict', async () => {
      // Create two test users
      const user1Data = {
        username: 'user1',
        email: 'user1@example.com',
        password: 'ValidPass123!'
      };

      const user2Data = {
        username: 'user2',
        email: 'user2@example.com',
        password: 'ValidPass123!'
      };

      // Sign up both users
      const { req: signupReq1 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: user1Data
      });

      const { req: signupReq2 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: user2Data
      });

      await signupHandler(signupReq1 as unknown as NextRequest);
      await signupHandler(signupReq2 as unknown as NextRequest);

      // Attempt concurrent logins
      const loginPromises = [
        (async () => {
          const { req, res } = createMocks({
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: { username: user1Data.username, password: user1Data.password }
          });
          await loginHandler(req as unknown as NextRequest);
          return { res, user: 'user1' };
        })(),
        (async () => {
          const { req, res } = createMocks({
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: { username: user2Data.username, password: user2Data.password }
          });
          await loginHandler(req as unknown as NextRequest);
          return { res, user: 'user2' };
        })()
      ];

      const results = await Promise.all(loginPromises);

      // Both logins should succeed
      results.forEach(({ res, user }) => {
        expect(res._getStatusCode()).toBe(200);
        const data = JSON.parse(res._getData());
        expect(data.accessToken).toBeDefined();
        expect(data.refreshToken).toBeDefined();
        
        // Verify tokens are different
        const decoded = jwt.decode(data.accessToken) as any;
        expect(decoded.username).toBe(user);
      });

      // Verify both refresh tokens are stored in database
      const refreshTokens = await prisma.refreshToken.findMany();
      expect(refreshTokens).toHaveLength(2);
      
      // Verify tokens belong to different users
      const userIds = refreshTokens.map(token => token.userId);
      expect(new Set(userIds).size).toBe(2);
    });
  });

  describe('CON-002: Multiple Sessions Per User', () => {
    it('should allow user to login twice and store two refresh tokens', async () => {
      // Create test user
      const userData = {
        username: 'multiuser',
        email: 'multi@example.com',
        password: 'ValidPass123!'
      };

      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // First login
      const { req: loginReq1, res: loginRes1 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      await loginHandler(loginReq1 as unknown as NextRequest);
      expect(loginRes1._getStatusCode()).toBe(200);
      const login1Data = JSON.parse(loginRes1._getData());

      // Second login (different session)
      const { req: loginReq2, res: loginRes2 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      await loginHandler(loginReq2 as unknown as NextRequest);
      expect(loginRes2._getStatusCode()).toBe(200);
      const login2Data = JSON.parse(loginRes2._getData());

      // Verify different tokens
      expect(login1Data.refreshToken).not.toBe(login2Data.refreshToken);
      expect(login1Data.accessToken).not.toBe(login2Data.accessToken);

      // Verify both refresh tokens are stored
      const user = await prisma.user.findUnique({
        where: { username: userData.username },
        include: { refreshTokens: true }
      });

      expect(user?.refreshTokens).toHaveLength(2);
    });
  });

  describe('CON-003: Session Isolation', () => {
    it('should maintain session isolation when logging out from one session', async () => {
      // Create test user
      const userData = {
        username: 'isolationuser',
        email: 'isolation@example.com',
        password: 'ValidPass123!'
      };

      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Create two sessions
      const { req: loginReq1, res: loginRes1 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      const { req: loginReq2, res: loginRes2 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      await loginHandler(loginReq1 as unknown as NextRequest);
      await loginHandler(loginReq2 as unknown as NextRequest);

      const session1 = JSON.parse(loginRes1._getData());
      const session2 = JSON.parse(loginRes2._getData());

      // Logout from first session
      const { req: logoutReq } = createMocks({
        method: 'POST',
        headers: { 
          'content-type': 'application/json',
          'authorization': `Bearer ${session1.accessToken}`
        },
        body: { refreshToken: session1.refreshToken }
      });

      await logoutHandler(logoutReq as unknown as NextRequest);

      // Verify second session is still valid
      const { req: refreshReq, res: refreshRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { refreshToken: session2.refreshToken }
      });

      await refreshHandler(refreshReq as unknown as NextRequest);
      expect(refreshRes._getStatusCode()).toBe(200);

      // Verify first session is invalid
      const { req: invalidRefreshReq, res: invalidRefreshRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { refreshToken: session1.refreshToken }
      });

      await refreshHandler(invalidRefreshReq as unknown as NextRequest);
      expect(invalidRefreshRes._getStatusCode()).toBe(401);
    });
  });

  describe('CON-004: Refresh Token Race Conditions', () => {
    it('should handle concurrent refresh token usage correctly', async () => {
      // Create test user and login
      const userData = {
        username: 'raceuser',
        email: 'race@example.com',
        password: 'ValidPass123!'
      };

      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(signupReq as unknown as NextRequest);

      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      const loginData = JSON.parse(loginRes._getData());

      // Attempt concurrent refresh token usage
      const refreshPromises = Array(3).fill(null).map(async (_, index) => {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: { refreshToken: loginData.refreshToken }
        });

        await refreshHandler(req as unknown as NextRequest);
        return { res, index };
      });

      const results = await Promise.all(refreshPromises);

      // Only one should succeed (first one), others should fail
      const successCount = results.filter(({ res }) => res._getStatusCode() === 200).length;
      const failureCount = results.filter(({ res }) => res._getStatusCode() === 401).length;

      expect(successCount).toBe(1);
      expect(failureCount).toBe(2);
    });
  });

  describe('CON-005: Concurrent Token Refresh', () => {
    it('should prevent duplicate token creation during concurrent refresh', async () => {
      // Create test user and login
      const userData = {
        username: 'concurrentuser',
        email: 'concurrent@example.com',
        password: 'ValidPass123!'
      };

      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Create multiple sessions
      const loginPromises = Array(3).fill(null).map(async () => {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: { username: userData.username, password: userData.password }
        });

        await loginHandler(req as unknown as NextRequest);
        return JSON.parse(res._getData());
      });

      const sessions = await Promise.all(loginPromises);

      // Verify all sessions have unique refresh tokens
      const refreshTokens = sessions.map(session => session.refreshToken);
      const uniqueTokens = new Set(refreshTokens);
      expect(uniqueTokens.size).toBe(refreshTokens.length);

      // Verify database consistency
      const user = await prisma.user.findUnique({
        where: { username: userData.username },
        include: { refreshTokens: true }
      });

      expect(user?.refreshTokens).toHaveLength(3);
    });
  });

  describe('CON-006: Session Cleanup', () => {
    it('should properly clean up refresh tokens on logout', async () => {
      // Create test user
      const userData = {
        username: 'cleanupuser',
        email: 'cleanup@example.com',
        password: 'ValidPass123!'
      };

      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Login to create session
      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { username: userData.username, password: userData.password }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      const loginData = JSON.parse(loginRes._getData());

      // Verify token exists in database
      let tokenCount = await prisma.refreshToken.count({
        where: { token: loginData.refreshToken }
      });
      expect(tokenCount).toBe(1);

      // Logout
      const { req: logoutReq, res: logoutRes } = createMocks({
        method: 'POST',
        headers: { 
          'content-type': 'application/json',
          'authorization': `Bearer ${loginData.accessToken}`
        },
        body: { refreshToken: loginData.refreshToken }
      });

      await logoutHandler(logoutReq as unknown as NextRequest);
      expect(logoutRes._getStatusCode()).toBe(200);

      // Verify token is removed from database
      tokenCount = await prisma.refreshToken.count({
        where: { token: loginData.refreshToken }
      });
      expect(tokenCount).toBe(0);
    });
  });
});