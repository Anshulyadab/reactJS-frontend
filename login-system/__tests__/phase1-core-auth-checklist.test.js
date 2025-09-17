/**
 * PHASE 1 - CORE AUTH CHECKLIST TESTS
 * 
 * This file validates ALL Phase 1 checkpoints:
 * ✅ Signup: Strong password, duplicate rejection, hashed storage, password history
 * ✅ Login: Valid login, refresh cookie security, error handling
 * ✅ Refresh: Token rotation, revocation, tamper detection
 * ✅ Logout: Token revocation, cookie clearing
 * ✅ Logout-All: All tokens/sessions revoked
 */

import { GET as healthGET } from '../src/app/api/health/route';
import { POST as signupPOST } from '../src/app/api/auth/signup/route';
import { POST as loginPOST } from '../src/app/api/auth/login/route';
import { POST as refreshPOST } from '../src/app/api/auth/refresh/route';
import { POST as logoutPOST } from '../src/app/api/auth/logout/route';
import { POST as logoutAllPOST } from '../src/app/api/auth/logout-all/route';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();

describe('🔐 Phase 1 - Core Auth Checklist', () => {
  let testUser = {
    username: `testuser_${Date.now()}`,
    password: 'StrongPass123!@#',
    weakPassword: '123'
  };
  
  let authTokens = {};
  let refreshCookie = '';

  beforeAll(async () => {
    // Ensure clean test environment
    await prisma.user.deleteMany({
      where: { username: { startsWith: 'testuser_' } }
    });
  });

  afterAll(async () => {
    // Cleanup test data
    await prisma.user.deleteMany({
      where: { username: { startsWith: 'testuser_' } }
    });
    await prisma.$disconnect();
  });

  describe('📝 SIGNUP CHECKPOINTS', () => {
    test('✅ Strong password required', async () => {
      const weakPasswordRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: testUser.weakPassword
        })
      });

      const response = await signupPOST(weakPasswordRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toMatch(/password.*requirements|weak|strong/i);
    });

    test('✅ Duplicate username rejected', async () => {
      // First signup should succeed
      const firstRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: testUser.password
        })
      });

      const firstResponse = await signupPOST(firstRequest);
      expect(firstResponse.status).toBe(201);

      // Second signup with same username should fail
      const duplicateRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: testUser.password
        })
      });

      const duplicateResponse = await signupPOST(duplicateRequest);
      const data = await duplicateResponse.json();

      expect(duplicateResponse.status).toBe(400);
      expect(data.error).toMatch(/already exists|duplicate|taken/i);
    });

    test('✅ User created with hashed password', async () => {
      const user = await prisma.user.findUnique({
        where: { username: testUser.username }
      });

      expect(user).toBeTruthy();
      expect(user.password).not.toBe(testUser.password); // Should be hashed
      expect(user.password.length).toBeGreaterThan(50); // bcrypt hash length
      
      // Verify password can be validated
      const isValid = await bcrypt.compare(testUser.password, user.password);
      expect(isValid).toBe(true);
    });

    test('✅ Password history entry created', async () => {
      const user = await prisma.user.findUnique({
        where: { username: testUser.username },
        include: { passwordHistory: true }
      });

      expect(user.passwordHistory).toHaveLength(1);
      expect(user.passwordHistory[0].passwordHash).toBe(user.password);
      expect(user.passwordHistory[0].createdAt).toBeTruthy();
    });
  });

  describe('🔑 LOGIN CHECKPOINTS', () => {
    test('✅ Valid login returns 200 { access }', async () => {
      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: testUser.password
        })
      });

      const response = await loginPOST(loginRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('access');
      expect(typeof data.access).toBe('string');
      expect(data.access.split('.')).toHaveLength(3); // JWT format

      authTokens.access = data.access;
    });

    test('✅ Refresh cookie set with HttpOnly, Secure, SameSite=Strict', async () => {
      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: testUser.password
        })
      });

      const response = await loginPOST(loginRequest);
      const setCookieHeader = response.headers.get('Set-Cookie');

      expect(setCookieHeader).toBeTruthy();
      expect(setCookieHeader).toMatch(/refresh=/);
      expect(setCookieHeader).toMatch(/HttpOnly/);
      expect(setCookieHeader).toMatch(/Secure/);
      expect(setCookieHeader).toMatch(/SameSite=Strict/);

      // Extract refresh token for later tests
      const refreshMatch = setCookieHeader.match(/refresh=([^;]+)/);
      if (refreshMatch) {
        refreshCookie = `refresh=${refreshMatch[1]}`;
      }
    });

    test('✅ Wrong password → 401', async () => {
      const wrongPasswordRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username,
          password: 'WrongPassword123!'
        })
      });

      const response = await loginPOST(wrongPasswordRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/invalid|incorrect|wrong/i);
    });

    test('✅ Missing fields → 400', async () => {
      const missingFieldsRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: testUser.username
          // Missing password
        })
      });

      const response = await loginPOST(missingFieldsRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toMatch(/required|missing|password/i);
    });
  });

  describe('🔄 REFRESH CHECKPOINTS', () => {
    let oldRefreshToken = '';
    let newAccessToken = '';

    test('✅ Valid refresh rotates old token (revoked)', async () => {
      // Store old refresh token
      oldRefreshToken = refreshCookie;

      const refreshRequest = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Cookie': refreshCookie
        }
      });

      const response = await refreshPOST(refreshRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('access');
      
      newAccessToken = data.access;
      
      // Should get new refresh cookie
      const newSetCookie = response.headers.get('Set-Cookie');
      expect(newSetCookie).toBeTruthy();
      
      const newRefreshMatch = newSetCookie.match(/refresh=([^;]+)/);
      if (newRefreshMatch) {
        refreshCookie = `refresh=${newRefreshMatch[1]}`;
      }
      
      // New refresh token should be different from old one
      expect(refreshCookie).not.toBe(oldRefreshToken);
    });

    test('✅ New access token returned', async () => {
      expect(newAccessToken).toBeTruthy();
      expect(typeof newAccessToken).toBe('string');
      expect(newAccessToken.split('.')).toHaveLength(3); // JWT format
      expect(newAccessToken).not.toBe(authTokens.access); // Should be different from original
    });

    test('✅ Reuse old refresh → 401 revoked', async () => {
      const oldRefreshRequest = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Cookie': oldRefreshToken
        }
      });

      const response = await refreshPOST(oldRefreshRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/invalid|revoked|expired/i);
    });

    test('✅ Tampered refresh → 401', async () => {
      const tamperedRefresh = 'refresh=tampered.token.here';
      
      const tamperedRequest = new Request('http://localhost:3000/api/auth/refresh', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Cookie': tamperedRefresh
        }
      });

      const response = await refreshPOST(tamperedRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/invalid|malformed|token/i);
    });
  });

  describe('🚪 LOGOUT CHECKPOINTS', () => {
    test('✅ Revokes refresh token from DB', async () => {
      // Get current refresh tokens count
      const user = await prisma.user.findUnique({
        where: { username: testUser.username },
        include: { refreshTokens: true }
      });
      
      const tokenCountBefore = user.refreshTokens.filter(t => !t.revoked).length;

      const logoutRequest = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Cookie': refreshCookie
        }
      });

      const response = await logoutPOST(logoutRequest);
      expect(response.status).toBe(200);

      // Check that refresh token is revoked in DB
      const userAfter = await prisma.user.findUnique({
        where: { username: testUser.username },
        include: { refreshTokens: true }
      });
      
      const tokenCountAfter = userAfter.refreshTokens.filter(t => !t.revoked).length;
      expect(tokenCountAfter).toBeLessThan(tokenCountBefore);
    });

    test('✅ Cookie cleared', async () => {
      const logoutRequest = new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Cookie': refreshCookie
        }
      });

      const response = await logoutPOST(logoutRequest);
      const clearCookieHeader = response.headers.get('Set-Cookie');

      expect(clearCookieHeader).toBeTruthy();
      expect(clearCookieHeader).toMatch(/refresh=.*expires=.*Thu.*01.*Jan.*1970/i); // Expired cookie
    });
  });

  describe('🚪🚪 LOGOUT-ALL CHECKPOINTS', () => {
    beforeAll(async () => {
      // Create multiple sessions for testing logout-all
      for (let i = 0; i < 3; i++) {
        const loginRequest = new Request('http://localhost:3000/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: testUser.username,
            password: testUser.password
          })
        });
        await loginPOST(loginRequest);
      }
    });

    test('✅ Revokes all refresh tokens for user', async () => {
      const logoutAllRequest = new Request('http://localhost:3000/api/auth/logout-all', {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${newAccessToken}`
        }
      });

      const response = await logoutAllPOST(logoutAllRequest);
      expect(response.status).toBe(200);

      // Check that all refresh tokens are revoked
      const user = await prisma.user.findUnique({
        where: { username: testUser.username },
        include: { refreshTokens: true }
      });
      
      const activeTokens = user.refreshTokens.filter(t => !t.revoked);
      expect(activeTokens).toHaveLength(0);
    });

    test('✅ Revokes all sessions for user', async () => {
      // Check that all sessions are revoked
      const user = await prisma.user.findUnique({
        where: { username: testUser.username },
        include: { sessions: true }
      });
      
      const activeSessions = user.sessions.filter(s => !s.revoked);
      expect(activeSessions).toHaveLength(0);
    });
  });

  describe('🏥 HEALTH CHECK (Baseline)', () => {
    test('✅ System health check passes', async () => {
      const healthRequest = new Request('http://localhost:3000/api/health');
      const response = await healthGET(healthRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.status).toBe('healthy');
      expect(data.database).toBe('connected');
    });
  });
});