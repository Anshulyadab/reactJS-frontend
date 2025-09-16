import { POST as setupHandler } from '@/app/api/auth/2fa/setup/route';
import { POST as verifyHandler } from '@/app/api/auth/2fa/verify/route';
import { POST as backupCodesHandler } from '@/app/api/auth/2fa/backup-codes/route';
import { POST as loginHandler } from '@/app/api/auth/login/route';
import { POST as signupHandler } from '@/app/api/auth/signup/route';
import { prisma } from '@/lib/prisma';
import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import jwt from 'jsonwebtoken';
import * as speakeasy from 'speakeasy';
import bcrypt from 'bcryptjs';

describe('Phase 3: 2FA Complete Flow Tests', () => {
  const timestamp = Date.now();
  const testUser = {
    username: `test2fauser${timestamp}`,
    email: `test2fa${timestamp}@example.com`,
    password: 'Password123!'
  };

  let accessToken: string;
  let userId: string;
  let twoFactorSecret: string;
  let backupCodes: string[];

  beforeAll(async () => {
    // Clean up and create test user
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });

    const { req: signupReq } = createMocks({
      method: 'POST',
      body: testUser,
    });

    const signupResponse = await signupHandler(signupReq as unknown as NextRequest);
    
    if (signupResponse.status !== 201) {
      const errorData = await signupResponse.json();
      console.error('Signup failed:', errorData);
      throw new Error(`Signup failed with status ${signupResponse.status}: ${JSON.stringify(errorData)}`);
    }
    
    const signupData = await signupResponse.json();
    userId = signupData.id;

    // Login to get access token
    const { req: loginReq } = createMocks({
      method: 'POST',
      body: {
        email: testUser.email,
        password: testUser.password
      },
    });

    const loginResponse = await loginHandler(loginReq as unknown as NextRequest);
    const loginData = await loginResponse.json();
    accessToken = loginData.accessToken;
  });

  afterAll(async () => {
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });
  });

  describe('Part 3.1 - 2FA Setup & Verify', () => {
    test('POST /api/auth/2fa/setup should return QR code and secret', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
      });

      const response = await setupHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('qrCode');
      expect(data).toHaveProperty('secret');
      expect(typeof data.qrCode).toBe('string');
      expect(typeof data.secret).toBe('string');
      
      twoFactorSecret = data.secret;

      // Verify secret is stored encrypted in DB
      const user = await prisma.user.findUnique({
        where: { id: userId }
      });
      expect(user?.twoFactorSecret).toBeTruthy();
      expect(user?.twoFactorSecret).not.toBe(data.secret); // Should be encrypted
    });

    test('POST /api/auth/2fa/verify with valid token should return success', async () => {
      // Generate valid OTP
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: { token }
      });

      const response = await verifyHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.success).toBe(true);

      // Verify 2FA is now enabled
      const user = await prisma.user.findUnique({
        where: { id: userId }
      });
      expect(user?.twoFactorEnabled).toBe(true);
    });

    test('POST /api/auth/2fa/verify with invalid token should return error', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: { token: '000000' }
      });

      const response = await verifyHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toBe('Invalid token');
    });
  });

  describe('Part 3.2 - Backup Codes', () => {
    test('POST /api/auth/2fa/backup-codes should return 10 codes', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
      });

      const response = await backupCodesHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.backupCodes).toHaveLength(10);
      expect(Array.isArray(data.backupCodes)).toBe(true);
      
      backupCodes = data.backupCodes;

      // Verify codes are stored hashed in DB
      const user = await prisma.user.findUnique({
        where: { id: userId },
        include: { backupCodes: true }
      });
      expect(user?.backupCodes).toHaveLength(10);
      
      // Verify codes are hashed (not plain text)
      const firstCode = backupCodes[0];
      const hashedCode = user?.backupCodes.find(bc => 
        bcrypt.compareSync(firstCode, bc.code)
      );
      expect(hashedCode).toBeTruthy();
    });

    test('Login with backup code should work once', async () => {
      const backupCode = backupCodes[0];

      const { req } = createMocks({
        method: 'POST',
        body: {
          email: testUser.email,
          password: testUser.password,
          backupCode
        },
      });

      const response = await loginHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeTruthy();
      expect(data.refreshToken).toBeTruthy();

      // Verify backup code is marked as used
      const user = await prisma.user.findUnique({
        where: { id: userId },
        include: { backupCodes: true }
      });
      const usedCode = user?.backupCodes.find(bc => 
        bcrypt.compareSync(backupCode, bc.code)
      );
      expect(usedCode?.used).toBe(true);
    });

    test('Reusing same backup code should fail', async () => {
      const backupCode = backupCodes[0]; // Same code as previous test

      const { req } = createMocks({
        method: 'POST',
        body: {
          email: testUser.email,
          password: testUser.password,
          backupCode
        },
      });

      const response = await loginHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toContain('Invalid');
    });

    test('Request backup codes again without reset should fail', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
      });

      const response = await backupCodesHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toContain('already generated');
    });
  });

  describe('Part 3.4 - Auth Flow with 2FA', () => {
    test('Login without OTP for 2FA-enabled user should fail', async () => {
      const { req } = createMocks({
        method: 'POST',
        body: {
          email: testUser.email,
          password: testUser.password
          // No twoFactorToken or backupCode
        },
      });

      const response = await loginHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toContain('2FA');
    });

    test('Login with valid OTP should succeed', async () => {
      // Generate valid OTP
      const token = speakeasy.totp({
        secret: twoFactorSecret,
        encoding: 'base32'
      });

      const { req } = createMocks({
        method: 'POST',
        body: {
          email: testUser.email,
          password: testUser.password,
          twoFactorToken: token
        },
      });

      const response = await loginHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeTruthy();
      expect(data.refreshToken).toBeTruthy();
    });

    test('Login with valid backup code should succeed', async () => {
      const backupCode = backupCodes[1]; // Use second backup code

      const { req } = createMocks({
        method: 'POST',
        body: {
          email: testUser.email,
          password: testUser.password,
          backupCode
        },
      });

      const response = await loginHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeTruthy();
      expect(data.refreshToken).toBeTruthy();
    });
  });

  describe('Security Checkpoints Verification', () => {
    test('2FA secret should be encrypted in database', async () => {
      const user = await prisma.user.findUnique({
        where: { id: userId }
      });
      
      expect(user?.twoFactorSecret).toBeTruthy();
      expect(user?.twoFactorSecret).not.toBe(twoFactorSecret);
      expect(user?.twoFactorSecret?.length).toBeGreaterThan(twoFactorSecret.length);
    });

    test('Backup codes should be hashed in database', async () => {
      const user = await prisma.user.findUnique({
        where: { id: userId },
        include: { backupCodes: true }
      });
      
      expect(user?.backupCodes.length).toBeGreaterThan(0);
      
      // Verify all codes are hashed (should start with bcrypt hash prefix)
      user?.backupCodes.forEach(bc => {
        expect(bc.code).toMatch(/^\$2[aby]\$/);
      });
    });

    test('Used backup codes should be marked as used', async () => {
      const user = await prisma.user.findUnique({
        where: { id: userId },
        include: { backupCodes: true }
      });
      
      const usedCodes = user?.backupCodes.filter(bc => bc.used);
      expect(usedCodes?.length).toBeGreaterThan(0);
    });
  });
});
