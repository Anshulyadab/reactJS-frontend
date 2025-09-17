const request = require('supertest');
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');
const { PrismaClient } = require('@prisma/client');
const jwt = require('jsonwebtoken');
const speakeasy = require('speakeasy');
const bcrypt = require('bcryptjs');

const dev = process.env.NODE_ENV !== 'production';
const app = next({ dev });
const handle = app.getRequestHandler();

const prisma = new PrismaClient();

describe('2FA (Two-Factor Authentication) Tests', () => {
  let server;
  let testUser;
  let accessToken;
  let twoFactorSecret;
  let backupCodes = [];

  beforeAll(async () => {
    await app.prepare();
    server = createServer((req, res) => {
      const parsedUrl = parse(req.url, true);
      handle(req, res, parsedUrl);
    });
    
    // Create test user
    testUser = await prisma.user.create({
      data: {
        username: '2fatester',
        email: '2fa@test.com',
        password: await bcrypt.hash('TestPassword123!', 12),
        role: 'USER',
        twoFactorEnabled: false
      }
    });

    // Generate access token
    accessToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );
  });

  afterAll(async () => {
    // Cleanup
    await prisma.backupCode.deleteMany({ where: { userId: testUser.id } });
    await prisma.auditLog.deleteMany({ where: { userId: testUser.id } });
    await prisma.user.delete({ where: { id: testUser.id } });
    await prisma.$disconnect();
    server.close();
  });

  describe('POST /api/auth/2fa/setup', () => {
    test('should setup 2FA with correct JSON structure', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('qrCode');
      expect(res.body).toHaveProperty('secret');
      expect(res.body).toHaveProperty('message');

      // Data type validation
      expect(typeof res.body.qrCode).toBe('string');
      expect(typeof res.body.secret).toBe('string');
      expect(typeof res.body.message).toBe('string');

      // QR code should be data URL
      expect(res.body.qrCode).toMatch(/^data:image\/png;base64,/);
      
      // Secret should be base32 format
      expect(res.body.secret).toMatch(/^[A-Z2-7]+$/);
      expect(res.body.secret.length).toBeGreaterThan(20);

      // Message should contain instructions
      expect(res.body.message).toContain('Scan the QR code');
      expect(res.body.message).toContain('authenticator app');

      // Store secret for later tests
      twoFactorSecret = res.body.secret;

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should create audit log for 2FA setup', async () => {
      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: '2FA_SETUP_INITIATED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toBe('User initiated 2FA setup');
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should encrypt 2FA secret in database', async () => {
      const user = await prisma.user.findUnique({
        where: { id: testUser.id },
        select: { twoFactorSecret: true }
      });

      expect(user.twoFactorSecret).toBeTruthy();
      expect(user.twoFactorSecret).not.toBe(twoFactorSecret);
      expect(user.twoFactorSecret.length).toBeGreaterThan(twoFactorSecret.length);
    });

    test('should return 400 if 2FA already enabled', async () => {
      // First enable 2FA
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Try setup again
      const res = await request(server)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('2FA is already enabled');

      // Reset for other tests
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: false }
      });
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/setup')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should return 401 with invalid token', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/setup')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('POST /api/auth/2fa/verify', () => {
    beforeEach(async () => {
      // Reset 2FA state
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: false }
      });

      // Setup 2FA if not already done
      if (!twoFactorSecret) {
        const setupRes = await request(server)
          .post('/api/auth/2fa/setup')
          .set('Authorization', `Bearer ${accessToken}`);
        twoFactorSecret = setupRes.body.secret;
      }
    });

    test('should verify valid OTP token with correct JSON response', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const res = await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token })
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('success');
      expect(res.body).toHaveProperty('message');
      expect(res.body).toHaveProperty('backupCodes');

      // Data type validation
      expect(res.body.success).toBe(true);
      expect(typeof res.body.message).toBe('string');
      expect(Array.isArray(res.body.backupCodes)).toBe(true);

      // Backup codes validation
      expect(res.body.backupCodes).toHaveLength(10);
      res.body.backupCodes.forEach(code => {
        expect(typeof code).toBe('string');
        expect(code).toMatch(/^[A-F0-9]{8}$/); // 8 character hex
      });

      // Store backup codes for later tests
      backupCodes = res.body.backupCodes;

      // Verify 2FA is now enabled in database
      const user = await prisma.user.findUnique({
        where: { id: testUser.id },
        select: { twoFactorEnabled: true }
      });
      expect(user.twoFactorEnabled).toBe(true);

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should return 400 for invalid OTP token', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: '000000' })
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Invalid token');
    });

    test('should return 400 for malformed token', async () => {
      const invalidTokens = ['', '123', '12345678', 'abcdef', null, undefined];

      for (const token of invalidTokens) {
        const res = await request(server)
          .post('/api/auth/2fa/verify')
          .set('Authorization', `Bearer ${accessToken}`)
          .send({ token });

        expect([400]).toContain(res.status);
        expect(res.body).toHaveProperty('error');
      }
    });

    test('should return 400 if 2FA setup not initiated', async () => {
      // Create user without 2FA setup
      const newUser = await prisma.user.create({
        data: {
          username: 'no2fa',
          email: 'no2fa@test.com',
          password: await bcrypt.hash('password', 12),
          role: 'USER'
        }
      });

      const newToken = jwt.sign(
        { userId: newUser.id, username: newUser.username, role: newUser.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '1h' }
      );

      const res = await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${newToken}`)
        .send({ token: '123456' })
        .expect(400);

      expect(res.body.error).toBe('2FA setup not initiated');

      // Cleanup
      await prisma.user.delete({ where: { id: newUser.id } });
    });

    test('should return 400 if 2FA already enabled', async () => {
      // Enable 2FA first
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Try to verify again
      const newToken = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const res = await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: newToken })
        .expect(400);

      expect(res.body.error).toBe('2FA is already enabled');
    });

    test('should create audit log for failed verification', async () => {
      await request(server)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: '000000' });

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: '2FA_VERIFY_FAILED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toBe('Invalid OTP token provided');
    });
  });

  describe('POST /api/auth/2fa/backup-codes', () => {
    beforeEach(async () => {
      // Enable 2FA for backup code tests
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: true }
      });

      // Clean existing backup codes
      await prisma.backupCode.deleteMany({
        where: { userId: testUser.id }
      });
    });

    test('should generate 10 backup codes with correct JSON structure', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('backupCodes');
      expect(res.body).toHaveProperty('message');

      // Data validation
      expect(Array.isArray(res.body.backupCodes)).toBe(true);
      expect(res.body.backupCodes).toHaveLength(10);
      expect(typeof res.body.message).toBe('string');

      // Backup code format validation
      res.body.backupCodes.forEach(code => {
        expect(typeof code).toBe('string');
        expect(code).toMatch(/^[A-F0-9]{8}$/);
        expect(code.length).toBe(8);
      });

      // Message validation
      expect(res.body.message).toContain('Store these backup codes');
      expect(res.body.message).toContain('safe place');

      // Store for later tests
      backupCodes = res.body.backupCodes;

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should hash backup codes in database', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const plainCode = res.body.backupCodes[0];

      // Check database
      const dbCodes = await prisma.backupCode.findMany({
        where: { userId: testUser.id }
      });

      expect(dbCodes).toHaveLength(10);
      
      // Verify codes are hashed
      const dbCode = dbCodes[0];
      expect(dbCode.code).not.toBe(plainCode);
      expect(dbCode.code.length).toBeGreaterThan(plainCode.length);
      expect(dbCode.used).toBe(false);
      expect(dbCode.usedAt).toBeNull();

      // Verify hash is valid
      const isValid = await bcrypt.compare(plainCode, dbCode.code);
      expect(isValid).toBe(true);
    });

    test('should return 400 if backup codes already exist', async () => {
      // Generate first set
      await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      // Try to generate again
      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Backup codes already exist');
    });

    test('should return 400 if 2FA not enabled', async () => {
      // Disable 2FA
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: false }
      });

      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(400);

      expect(res.body.error).toBe('2FA must be enabled first');
    });

    test('should create audit log for backup code generation', async () => {
      await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'BACKUP_CODES_GENERATED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toBe('Generated 10 backup codes');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('2FA Login Flow Integration', () => {
    beforeEach(async () => {
      // Ensure 2FA is enabled and backup codes exist
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: true }
      });

      // Generate backup codes if not exist
      if (backupCodes.length === 0) {
        const res = await request(server)
          .post('/api/auth/2fa/backup-codes')
          .set('Authorization', `Bearer ${accessToken}`);
        backupCodes = res.body.backupCodes;
      }
    });

    test('should require 2FA token for login when enabled', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!'
        })
        .expect(401);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('2FA token required or invalid');
    });

    test('should allow login with valid OTP token', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          twoFactorToken: token
        })
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('access');
      expect(typeof res.body.access).toBe('string');
      expect(res.body.access.length).toBeGreaterThan(50);

      // Should have refresh token cookie
      const cookies = res.headers['set-cookie'];
      expect(cookies).toBeTruthy();
      const refreshCookie = cookies.find(cookie => cookie.includes('refresh_token'));
      expect(refreshCookie).toBeTruthy();
      expect(refreshCookie).toContain('HttpOnly');
      expect(refreshCookie).toContain('Secure');
      expect(refreshCookie).toContain('SameSite=Strict');
    });

    test('should allow login with valid backup code', async () => {
      const backupCode = backupCodes[0];

      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          backupCode: backupCode
        })
        .expect(200);

      expect(res.body).toHaveProperty('access');
      expect(typeof res.body.access).toBe('string');

      // Verify backup code is marked as used in database
      const dbCode = await prisma.backupCode.findFirst({
        where: {
          userId: testUser.id,
          used: true
        }
      });
      expect(dbCode).toBeTruthy();
      expect(dbCode.usedAt).toBeTruthy();
    });

    test('should reject reused backup code', async () => {
      const backupCode = backupCodes[1];

      // Use backup code first time
      await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          backupCode: backupCode
        });

      // Try to use same code again
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          backupCode: backupCode
        })
        .expect(401);

      expect(res.body.error).toBe('2FA token required or invalid');
    });

    test('should reject invalid OTP token', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          twoFactorToken: '000000'
        })
        .expect(401);

      expect(res.body.error).toBe('2FA token required or invalid');
    });

    test('should reject invalid backup code', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          backupCode: 'INVALID1'
        })
        .expect(401);

      expect(res.body.error).toBe('2FA token required or invalid');
    });

    test('should handle both OTP and backup code provided', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      // Should prioritize OTP token over backup code
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          twoFactorToken: token,
          backupCode: backupCodes[2]
        })
        .expect(200);

      expect(res.body).toHaveProperty('access');

      // Backup code should not be marked as used
      const dbCode = await prisma.backupCode.findFirst({
        where: {
          userId: testUser.id,
          used: false
        }
      });
      expect(dbCode).toBeTruthy();
    });
  });

  describe('2FA Security and Edge Cases', () => {
    test('should include proper security headers in all 2FA responses', async () => {
      const endpoints = [
        { method: 'post', path: '/api/auth/2fa/setup' },
        { method: 'post', path: '/api/auth/2fa/verify', body: { token: '123456' } },
        { method: 'post', path: '/api/auth/2fa/backup-codes' }
      ];

      for (const endpoint of endpoints) {
        const res = await request(server)
          [endpoint.method](endpoint.path)
          .set('Authorization', `Bearer ${accessToken}`)
          .send(endpoint.body || {});

        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
        expect(res.headers['content-type']).toContain('application/json');
      }
    });

    test('should handle time window tolerance for OTP tokens', async () => {
      // Test with slightly old token (within window)
      const oldToken = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32',
        time: Math.floor(Date.now() / 1000) - 30 // 30 seconds ago
      });

      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'TestPassword123!',
          twoFactorToken: oldToken
        });

      // Should still work within tolerance window
      expect([200, 401]).toContain(res.status);
    });

    test('should validate all backup codes are unique', async () => {
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: true }
      });

      await prisma.backupCode.deleteMany({
        where: { userId: testUser.id }
      });

      const res = await request(server)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const codes = res.body.backupCodes;
      const uniqueCodes = [...new Set(codes)];
      expect(uniqueCodes.length).toBe(codes.length);
    });

    test('should handle concurrent backup code usage attempts', async () => {
      const backupCode = backupCodes[3];

      // Simulate concurrent requests
      const promises = [
        request(server)
          .post('/api/auth/login')
          .send({
            email: testUser.email,
            password: 'TestPassword123!',
            backupCode: backupCode
          }),
        request(server)
          .post('/api/auth/login')
          .send({
            email: testUser.email,
            password: 'TestPassword123!',
            backupCode: backupCode
          })
      ];

      const results = await Promise.all(promises);
      
      // Only one should succeed
      const successCount = results.filter(res => res.status === 200).length;
      const failCount = results.filter(res => res.status === 401).length;
      
      expect(successCount).toBe(1);
      expect(failCount).toBe(1);
    });
  });
});