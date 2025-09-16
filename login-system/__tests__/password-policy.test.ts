import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { 
  validatePasswordComplexity, 
  checkPasswordHistory, 
  addPasswordToHistory,
  validatePasswordChange,
  DEFAULT_PASSWORD_POLICY 
} from '@/lib/password-policy';

// Import route handlers
import { POST as signupHandler } from '@/app/api/auth/signup/route';
import { PUT as changePasswordHandler } from '@/app/api/auth/change-password/route';

describe('Password Policy Tests', () => {
  let testUser: any;
  let userToken: string;

  beforeEach(async () => {
    // Clean up database
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();

    // Create test user
    const hashedPassword = await bcrypt.hash('TestPassword123!', 10);
    testUser = await prisma.user.create({
      data: {
        username: 'testuser',
        email: 'test@example.com',
        password: hashedPassword,
        role: 'USER'
      }
    });

    // Add initial password to history
    await addPasswordToHistory(testUser.id, hashedPassword);

    userToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET!,
      { expiresIn: '1h' }
    );
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();
  });

  describe('Password Complexity Validation', () => {
    it('should reject passwords that are too short', () => {
      const result = validatePasswordComplexity('short');
      expect(result.isValid).toBe(false);
      expect(result.errors).toContain('Password must be at least 8 characters long');
    });

    it('should reject passwords without uppercase letters', () => {
      const result = validatePasswordComplexity('password123!');
      expect(result.isValid).toBe(false);
      expect(result.errors).toContain('Password must contain at least one uppercase letter');
    });

    it('should reject passwords without lowercase letters', () => {
      const result = validatePasswordComplexity('PASSWORD123!');
      expect(result.isValid).toBe(false);
      expect(result.errors).toContain('Password must contain at least one lowercase letter');
    });

    it('should reject passwords without numbers', () => {
      const result = validatePasswordComplexity('Password!');
      expect(result.isValid).toBe(false);
      expect(result.errors).toContain('Password must contain at least one number');
    });

    it('should reject passwords without special characters', () => {
      const result = validatePasswordComplexity('Password123');
      expect(result.isValid).toBe(false);
      expect(result.errors).toContain('Password must contain at least one special character');
    });

    it('should accept passwords that meet all requirements', () => {
      const result = validatePasswordComplexity('StrongPassword123!');
      expect(result.isValid).toBe(true);
      expect(result.errors).toHaveLength(0);
    });

    it('should return multiple errors for passwords with multiple issues', () => {
      const result = validatePasswordComplexity('weak');
      expect(result.isValid).toBe(false);
      expect(result.errors.length).toBeGreaterThan(1);
    });
  });

  describe('Password History Tracking', () => {
    it('should detect password reuse', async () => {
      // Add some passwords to history
      const oldPassword1 = await bcrypt.hash('OldPassword123!', 10);
      const oldPassword2 = await bcrypt.hash('AnotherOld456!', 10);
      
      await addPasswordToHistory(testUser.id, oldPassword1);
      await addPasswordToHistory(testUser.id, oldPassword2);

      // Try to reuse an old password
      const isNotInHistory = await checkPasswordHistory(testUser.id, 'OldPassword123!');
      expect(isNotInHistory).toBe(false);
    });

    it('should allow new passwords not in history', async () => {
      const isNotInHistory = await checkPasswordHistory(testUser.id, 'BrandNewPassword789!');
      expect(isNotInHistory).toBe(true);
    });

    it('should maintain password history limit', async () => {
      // Add more passwords than the history limit
      const passwords = [
        'Password1!', 'Password2!', 'Password3!', 
        'Password4!', 'Password5!', 'Password6!', 
        'Password7!', 'Password8!'
      ];

      for (const pwd of passwords) {
        const hash = await bcrypt.hash(pwd, 10);
        await addPasswordToHistory(testUser.id, hash);
      }

      // Check that only the most recent passwords are kept
      const historyCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });

      expect(historyCount).toBeLessThanOrEqual(DEFAULT_PASSWORD_POLICY.historyCount + 1); // +1 for initial password
    });

    it('should validate password change with both complexity and history', async () => {
      // Test weak password
      const weakResult = await validatePasswordChange(testUser.id, 'weak');
      expect(weakResult.isValid).toBe(false);
      expect(weakResult.errors.some(e => e.includes('characters long'))).toBe(true);

      // Test reused password
      const reusedResult = await validatePasswordChange(testUser.id, 'TestPassword123!');
      expect(reusedResult.isValid).toBe(false);
      expect(reusedResult.errors.some(e => e.includes('used recently'))).toBe(true);

      // Test valid new password
      const validResult = await validatePasswordChange(testUser.id, 'NewValidPassword123!');
      expect(validResult.isValid).toBe(true);
      expect(validResult.errors).toHaveLength(0);
    });
  });

  describe('Signup with Password Policy', () => {
    it('should reject signup with weak password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          username: 'newuser',
          email: 'newuser@example.com',
          password: 'weak'
        })
      });

      const response = await signupHandler(request);
      expect(response.status).toBe(400);
      
      const data = await response.json();
      expect(data.error).toContain('complexity requirements');
      expect(data.details).toBeDefined();
    });

    it('should accept signup with strong password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          username: 'newuser',
          email: 'newuser@example.com',
          password: 'StrongPassword123!'
        })
      });

      const response = await signupHandler(request);
      expect(response.status).toBe(201);
      
      // Check that password was added to history
      const newUser = await prisma.user.findUnique({
        where: { username: 'newuser' }
      });
      
      const historyCount = await prisma.passwordHistory.count({
        where: { userId: newUser!.id }
      });
      
      expect(historyCount).toBe(1);
    });
  });

  describe('Password Change with Policy', () => {
    it('should reject password change with weak new password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/change-password', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          currentPassword: 'TestPassword123!',
          newPassword: 'weak'
        })
      });

      const response = await changePasswordHandler(request);
      expect(response.status).toBe(400);
      
      const data = await response.json();
      expect(data.error).toContain('does not meet requirements');
    });

    it('should reject password change when reusing old password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/change-password', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          currentPassword: 'TestPassword123!',
          newPassword: 'TestPassword123!' // Same as current
        })
      });

      const response = await changePasswordHandler(request);
      expect(response.status).toBe(400);
      
      const data = await response.json();
      expect(data.error).toContain('does not meet requirements');
      expect(data.details.some((e: string) => e.includes('used recently'))).toBe(true);
    });

    it('should accept password change with valid new password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/change-password', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          currentPassword: 'TestPassword123!',
          newPassword: 'NewStrongPassword456!'
        })
      });

      const response = await changePasswordHandler(request);
      expect(response.status).toBe(200);
      
      // Check that new password was added to history
      const historyCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });
      
      expect(historyCount).toBe(2); // Original + new password
      
      // Check that audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'PASSWORD_CHANGED'
        }
      });
      
      expect(auditLog).toBeTruthy();
    });

    it('should reject password change with incorrect current password', async () => {
      const request = new NextRequest('http://localhost:3000/api/auth/change-password', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          currentPassword: 'WrongPassword123!',
          newPassword: 'NewStrongPassword456!'
        })
      });

      const response = await changePasswordHandler(request);
      expect(response.status).toBe(400);
      
      const data = await response.json();
      expect(data.error).toContain('Current password is incorrect');
    });
  });
});