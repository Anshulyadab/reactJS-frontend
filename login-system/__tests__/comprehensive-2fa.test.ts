import request from 'supertest';
import { PrismaClient } from '@prisma/client';
import * as speakeasy from 'speakeasy';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();
const baseURL = process.env.BASE_URL || 'http://localhost:3000';

describe('Comprehensive 2FA Tests', () => {
  let testUser: any;
  let accessToken: string;
  let twoFactorSecret: string;
  let backupCodes: string[];

  beforeAll(async () => {
    // Create test user
    const timestamp = Date.now();
    const userData = {
      username: `test2fa${timestamp}`,
      password: 'TestPassword123!'
    };

    const signupResponse = await request(baseURL)
      .post('/api/auth/signup')
      .send(userData);

    testUser = signupResponse.body;

    // Login to get access token
    const loginResponse = await request(baseURL)
      .post('/api/auth/login')
      .send(userData);

    accessToken = loginResponse.body.access;
  });

  afterAll(async () => {
    // Clean up test data
    if (testUser?.id) {
      await prisma.auditLog.deleteMany({ where: { userId: testUser.id } });
      await prisma.backupCode.deleteMany({ where: { userId: testUser.id } });
      await prisma.session.deleteMany({ where: { userId: testUser.id } });
      await prisma.refreshToken.deleteMany({ where: { userId: testUser.id } });
      await prisma.user.delete({ where: { id: testUser.id } });
    }
    await prisma.$disconnect();
  });

  describe('2FA Setup Endpoint', () => {
    it('should return QR code and secret with correct JSON structure', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toMatch(/application\/json/);

      // Validate JSON structure
      expect(response.body).toHaveProperty('qrCode');
      expect(response.body).toHaveProperty('secret');
      expect(response.body).toHaveProperty('message');

      // Validate field values
      expect(typeof response.body.qrCode).toBe('string');
      expect(response.body.qrCode).toMatch(/^data:image\/png;base64,/);
      expect(typeof response.body.secret).toBe('string');
      expect(response.body.secret).toHaveLength(32);
      expect(response.body.message).toContain('Scan the QR code');

      twoFactorSecret = response.body.secret;

      // Verify secret is encrypted in database
      const user = await prisma.user.findUnique({
        where: { id: testUser.id },
        select: { twoFactorSecret: true }
      });
      expect(user?.twoFactorSecret).toBeTruthy();
      expect(user?.twoFactorSecret).not.toBe(response.body.secret);
    });

    it('should reject setup if 2FA already enabled', async () => {
      // First enable 2FA
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Try setup again
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.headers['content-type']).toMatch(/application\/json/);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('2FA is already enabled');
    });

    it('should require authentication', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup');

      expect(response.status).toBe(401);
      expect(response.body).toHaveProperty('error');
    });

    it('should include security headers', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.headers).toHaveProperty('x-content-type-options');
      expect(response.headers).toHaveProperty('x-frame-options');
    });
  });

  describe('2FA Verify Endpoint', () => {
    beforeEach(async () => {
      // Reset 2FA for each test
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: false }
      });

      // Setup 2FA
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);
      
      twoFactorSecret = setupResponse.body.secret;
    });

    it('should verify valid token and return success JSON', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const response = await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toMatch(/application\/json/);

      // Validate JSON structure
      expect(response.body).toHaveProperty('success');
      expect(response.body).toHaveProperty('message');

      // Validate field values
      expect(response.body.success).toBe(true);
      expect(response.body.message).toBe('2FA has been successfully enabled');

      // Verify 2FA is enabled in database
      const user = await prisma.user.findUnique({
        where: { id: testUser.id },
        select: { twoFactorEnabled: true }
      });
      expect(user?.twoFactorEnabled).toBe(true);
    });

    it('should reject invalid token with error JSON', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: '000000' });

      expect(response.status).toBe(400);
      expect(response.headers['content-type']).toMatch(/application\/json/);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('Invalid token');
    });

    it('should reject if 2FA setup not initiated', async () => {
      // Clear 2FA secret
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorSecret: null }
      });

      const response = await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: '123456' });

      expect(response.status).toBe(400);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('2FA setup not initiated');
    });

    it('should create audit log for verification', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: '2FA_ENABLED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toBe('2FA successfully enabled for user');
    });
  });

  describe('Backup Codes Endpoint', () => {
    beforeEach(async () => {
      // Enable 2FA first
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);
      
      const token = speakeasy.totp({
        secret: setupResponse.body.secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Clear any existing backup codes
      await prisma.backupCode.deleteMany({
        where: { userId: testUser.id }
      });
    });

    it('should generate 10 backup codes with correct JSON structure', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toMatch(/application\/json/);

      // Validate JSON structure
      expect(response.body).toHaveProperty('backupCodes');
      expect(response.body).toHaveProperty('message');

      // Validate field values
      expect(Array.isArray(response.body.backupCodes)).toBe(true);
      expect(response.body.backupCodes).toHaveLength(10);
      expect(response.body.message).toContain('Store these backup codes');

      // Validate each backup code format
      response.body.backupCodes.forEach((code: string) => {
        expect(typeof code).toBe('string');
        expect(code).toHaveLength(8);
        expect(code).toMatch(/^[A-F0-9]{8}$/);
      });

      backupCodes = response.body.backupCodes;

      // Verify codes are hashed in database
      const dbCodes = await prisma.backupCode.findMany({
        where: { userId: testUser.id }
      });
      expect(dbCodes).toHaveLength(10);
      
      // Verify codes are hashed (bcrypt format)
      dbCodes.forEach(dbCode => {
        expect(dbCode.code).toMatch(/^\$2[aby]\$/);
      });
    });

    it('should reject if 2FA not enabled', async () => {
      // Disable 2FA
      await prisma.user.update({
        where: { id: testUser.id },
        data: { twoFactorEnabled: false }
      });

      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('2FA must be enabled first');
    });

    it('should reject if backup codes already exist', async () => {
      // Generate first set
      await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      // Try to generate again
      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toContain('already exist');
    });

    it('should create audit log for backup code generation', async () => {
      await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'BACKUP_CODES_GENERATED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toBe('Generated 10 backup codes');
    });
  });

  describe('2FA Login Flow', () => {
    beforeEach(async () => {
      // Setup and enable 2FA
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);
      
      const token = speakeasy.totp({
        secret: setupResponse.body.secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      twoFactorSecret = setupResponse.body.secret;

      // Generate backup codes
      const backupResponse = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);
      
      backupCodes = backupResponse.body.backupCodes;
    });

    it('should require 2FA token for login', async () => {
      const response = await request(baseURL)
        .post('/api/auth/login')
        .send({
          username: testUser.username,
          password: 'TestPassword123!'
        });

      expect(response.status).toBe(401);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('2FA token required or invalid');
    });

    it('should allow login with valid OTP token', async () => {
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const response = await request(baseURL)
        .post('/api/auth/login')
        .send({
          username: testUser.username,
          password: 'TestPassword123!',
          twoFactorToken: token
        });

      expect(response.status).toBe(200);
      expect(response.body).toHaveProperty('access');
      expect(typeof response.body.access).toBe('string');
    });

    it('should allow login with valid backup code', async () => {
      const backupCode = backupCodes[0];

      const response = await request(baseURL)
        .post('/api/auth/login')
        .send({
          username: testUser.username,
          password: 'TestPassword123!',
          backupCode: backupCode
        });

      expect(response.status).toBe(200);
      expect(response.body).toHaveProperty('access');

      // Verify backup code is marked as used
      const dbCode = await prisma.backupCode.findFirst({
        where: {
          userId: testUser.id,
          used: true
        }
      });
      expect(dbCode).toBeTruthy();
    });

    it('should reject reused backup code', async () => {
      const backupCode = backupCodes[1];

      // Use backup code first time
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          username: testUser.username,
          password: 'TestPassword123!',
          backupCode: backupCode
        });

      // Try to use same code again
      const response = await request(baseURL)
        .post('/api/auth/login')
        .send({
          username: testUser.username,
          password: 'TestPassword123!',
          backupCode: backupCode
        });

      expect(response.status).toBe(401);
      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toBe('2FA token required or invalid');
    });
  });

  describe('Security Validations', () => {
    it('should encrypt 2FA secret in database', async () => {
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const user = await prisma.user.findUnique({
        where: { id: testUser.id },
        select: { twoFactorSecret: true }
      });

      expect(user?.twoFactorSecret).toBeTruthy();
      expect(user?.twoFactorSecret).not.toBe(setupResponse.body.secret);
      expect(user?.twoFactorSecret?.length).toBeGreaterThan(setupResponse.body.secret.length);
    });

    it('should hash backup codes in database', async () => {
      // Enable 2FA first
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);
      
      const token = speakeasy.totp({
        secret: setupResponse.body.secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      const backupResponse = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const dbCodes = await prisma.backupCode.findMany({
        where: { userId: testUser.id }
      });

      // Verify each backup code is properly hashed
      backupResponse.body.backupCodes.forEach((plainCode: string) => {
        const matchingDbCode = dbCodes.find(dbCode => 
          bcrypt.compareSync(plainCode, dbCode.code)
        );
        expect(matchingDbCode).toBeTruthy();
      });
    });

    it('should include proper security headers', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.headers).toHaveProperty('x-content-type-options');
      expect(response.headers).toHaveProperty('x-frame-options');
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['x-frame-options']).toBe('DENY');
    });
  });
});