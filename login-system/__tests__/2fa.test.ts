import { describe, it, expect, beforeAll, afterAll, beforeEach } from '@jest/globals';
import request from 'supertest';
import { PrismaClient } from '../node_modules/.prisma/client-test';
import bcrypt from 'bcryptjs';
import * as speakeasy from 'speakeasy';

const prisma = new PrismaClient();
const baseURL = 'http://localhost:3000';

describe('Phase 3: 2FA + Session Management', () => {
  let testUser: any;
  let accessToken: string;
  let refreshToken: string;
  let twoFactorSecret: string;

  beforeAll(async () => {
    // Clean up any existing test data
    await prisma.auditLog.deleteMany({ where: { userId: { contains: 'test' } } });
    await prisma.backupCode.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({ where: { email: { contains: 'test' } } });
  });

  beforeEach(async () => {
    // Clean up any existing test user
    await prisma.user.deleteMany({ where: { email: 'test2fa@example.com' } });
    
    // Create test user
    const hashedPassword = await bcrypt.hash('testpassword123', 12);
    testUser = await prisma.user.create({
      data: {
        username: 'test2fa',
        email: 'test2fa@example.com',
        password: hashedPassword,
        role: 'USER'
      }
    });

    // Login to get tokens
    const loginResponse = await request(baseURL)
      .post('/api/auth/login')
      .send({
        email: 'test2fa@example.com',
        password: 'testpassword123'
      });

    accessToken = loginResponse.body.accessToken;
    refreshToken = loginResponse.body.refreshToken;
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany({ where: { userId: testUser?.id } });
    await prisma.backupCode.deleteMany({ where: { userId: testUser?.id } });
    await prisma.session.deleteMany({ where: { userId: testUser?.id } });
    await prisma.refreshToken.deleteMany({ where: { userId: testUser?.id } });
    await prisma.user.deleteMany({ where: { email: { contains: 'test' } } });
    await prisma.$disconnect();
  });

  describe('Part 3.1 - 2FA Setup & Verify', () => {
    it('should generate QR code and secret for 2FA setup', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body).toHaveProperty('qrCode');
      expect(response.body).toHaveProperty('secret');
      expect(response.body.qrCode).toMatch(/^data:image\/png;base64,/);
      expect(response.body.secret).toHaveLength(32);

      twoFactorSecret = response.body.secret;
    });

    it('should reject 2FA setup if already enabled', async () => {
      // First setup
      await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      // Enable 2FA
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
      expect(response.body.error).toBe('2FA is already enabled');
    });

    it('should verify valid OTP token and enable 2FA', async () => {
      // Setup 2FA first
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const secret = setupResponse.body.secret;
      const token = speakeasy.totp({
        secret: secret,
        encoding: 'base32'
      });

      const response = await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.message).toBe('2FA has been successfully enabled');
    });

    it('should reject invalid OTP token', async () => {
      // Setup 2FA first
      await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const response = await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token: '123456' });

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('Invalid token');
    });

    it('should require OTP for login when 2FA is enabled', async () => {
      // Setup and enable 2FA
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const secret = setupResponse.body.secret;
      const token = speakeasy.totp({
        secret: secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Try login without OTP
      const loginResponse = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123'
        });

      expect(loginResponse.status).toBe(401);
      expect(loginResponse.body.error).toBe('2FA token required or invalid');
    });

    it('should allow login with valid OTP when 2FA is enabled', async () => {
      // Setup and enable 2FA
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const secret = setupResponse.body.secret;
      let token = speakeasy.totp({
        secret: secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });

      // Generate new token for login
      token = speakeasy.totp({
        secret: secret,
        encoding: 'base32'
      });

      const loginResponse = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123',
          twoFactorToken: token
        });

      expect(loginResponse.status).toBe(200);
      expect(loginResponse.body).toHaveProperty('accessToken');
      expect(loginResponse.body).toHaveProperty('refreshToken');
      expect(loginResponse.body.user.twoFactorEnabled).toBe(true);
    });
  });

  describe('Part 3.2 - Backup Codes', () => {
    beforeEach(async () => {
      // Setup and enable 2FA for backup code tests
      const setupResponse = await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      const secret = setupResponse.body.secret;
      const token = speakeasy.totp({
        secret: secret,
        encoding: 'base32'
      });

      await request(baseURL)
        .post('/api/auth/2fa/verify')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ token });
    });

    it('should generate 10 backup codes', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body.backupCodes).toHaveLength(10);
      expect(response.body.backupCodes[0]).toHaveLength(8);
      expect(response.body.message).toContain('Store these backup codes in a safe place');
    });

    it('should reject backup code generation if codes already exist', async () => {
      // Generate first set
      await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      // Try to generate again
      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.body.error).toContain('Backup codes already exist');
    });

    it('should allow login with valid backup code', async () => {
      // Generate backup codes
      const backupResponse = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const backupCode = backupResponse.body.backupCodes[0];

      const loginResponse = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123',
          backupCode: backupCode
        });

      expect(loginResponse.status).toBe(200);
      expect(loginResponse.body).toHaveProperty('accessToken');
    });

    it('should mark backup code as used after login', async () => {
      // Generate backup codes
      const backupResponse = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      const backupCode = backupResponse.body.backupCodes[0];

      // Use backup code for login
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123',
          backupCode: backupCode
        });

      // Try to use same backup code again
      const secondLoginResponse = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123',
          backupCode: backupCode
        });

      expect(secondLoginResponse.status).toBe(401);
      expect(secondLoginResponse.body.error).toBe('2FA token required or invalid');
    });
  });

  describe('Part 3.3 - Session Tracking', () => {
    it('should create session record on login', async () => {
      const loginResponse = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123'
        });

      expect(loginResponse.status).toBe(200);

      // Check if session was created
      const sessions = await prisma.session.findMany({
        where: { userId: testUser.id }
      });

      expect(sessions).toHaveLength(1);
      expect(sessions[0].ipAddress).toBeDefined();
      expect(sessions[0].userAgent).toBeDefined();
      expect(sessions[0].revoked).toBe(false);
    });

    it('should list active sessions', async () => {
      const response = await request(baseURL)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body.sessions).toBeInstanceOf(Array);
      expect(response.body.sessions.length).toBeGreaterThan(0);
      expect(response.body.sessions[0]).toHaveProperty('id');
      expect(response.body.sessions[0]).toHaveProperty('ipAddress');
      expect(response.body.sessions[0]).toHaveProperty('userAgent');
      expect(response.body.sessions[0]).toHaveProperty('isCurrentSession');
    });

    it('should revoke all other sessions', async () => {
      // Create additional session
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123'
        });

      const response = await request(baseURL)
        .delete('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(200);
      expect(response.body.message).toContain('revoked');
    });

    it('should revoke specific session', async () => {
      // Get sessions list
      const sessionsResponse = await request(baseURL)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`);

      const sessionId = sessionsResponse.body.sessions[0].id;

      // Try to revoke current session (should fail)
      const response = await request(baseURL)
        .delete(`/api/sessions/${sessionId}`)
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('Cannot revoke current session');
    });
  });

  describe('Part 3.4 - Auth Flow with 2FA', () => {
    it('should work with standard login when 2FA is disabled', async () => {
      const response = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'test2fa@example.com',
          password: 'testpassword123'
        });

      expect(response.status).toBe(200);
      expect(response.body.user.twoFactorEnabled).toBe(false);
    });

    it('should require 2FA setup before generating backup codes', async () => {
      const response = await request(baseURL)
        .post('/api/auth/2fa/backup-codes')
        .set('Authorization', `Bearer ${accessToken}`);

      expect(response.status).toBe(400);
      expect(response.body.error).toBe('2FA must be enabled first');
    });

    it('should create audit logs for 2FA actions', async () => {
      // Setup 2FA
      await request(baseURL)
        .post('/api/auth/2fa/setup')
        .set('Authorization', `Bearer ${accessToken}`);

      // Check audit log
      const auditLogs = await prisma.auditLog.findMany({
        where: { 
          userId: testUser.id,
          action: '2FA_SETUP_INITIATED'
        }
      });

      expect(auditLogs).toHaveLength(1);
      expect(auditLogs[0].details).toBe('User initiated 2FA setup');
    });
  });
});