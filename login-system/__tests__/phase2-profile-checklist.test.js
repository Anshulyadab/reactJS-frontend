/**
 * PHASE 2 - PROFILE CHECKLIST TESTS
 * 
 * This file validates ALL Phase 2 checkpoints:
 * ✅ GET /user/me: Valid access token returns JSON with all fields (null if empty), 401 for missing/expired
 * ✅ PUT /user/update: Updates allowed fields only, ignores disallowed fields, upserts profile if missing
 */

import { GET as profileGET, PUT as profilePUT } from '../src/app/api/user/me/route';
import { POST as signupPOST } from '../src/app/api/auth/signup/route';
import { POST as loginPOST } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();

describe('👤 Phase 2 - Profile Checklist', () => {
  let testUser = {
    username: `profileuser_${Date.now()}`,
    password: 'StrongPass123!@#'
  };
  
  let accessToken = '';
  let userId = '';

  beforeAll(async () => {
    // Clean up any existing test users
    await prisma.user.deleteMany({
      where: { username: { startsWith: 'profileuser_' } }
    });

    // Create test user
    const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: testUser.username,
        password: testUser.password
      })
    });
    await signupPOST(signupRequest);

    // Login to get access token
    const loginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: testUser.username,
        password: testUser.password
      })
    });
    
    const loginResponse = await loginPOST(loginRequest);
    const loginData = await loginResponse.json();
    accessToken = loginData.access;

    // Decode token to get userId
    const decoded = jwt.decode(accessToken);
    userId = decoded.userId;
  });

  afterAll(async () => {
    // Cleanup test data
    await prisma.user.deleteMany({
      where: { username: { startsWith: 'profileuser_' } }
    });
    await prisma.$disconnect();
  });

  describe('📖 GET /user/me CHECKPOINTS', () => {
    test('✅ Valid access token → returns JSON with all fields (null if empty)', async () => {
      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      
      // Check required user fields
      expect(data).toHaveProperty('id');
      expect(data).toHaveProperty('username');
      expect(data).toHaveProperty('role');
      expect(data).toHaveProperty('createdAt');
      expect(data).toHaveProperty('updatedAt');
      
      // Check profile fields (should be null if not set)
      expect(data).toHaveProperty('displayName');
      expect(data).toHaveProperty('bio');
      expect(data).toHaveProperty('avatar');
      expect(data).toHaveProperty('location');
      expect(data).toHaveProperty('website');
      
      // Verify user data
      expect(data.username).toBe(testUser.username);
      expect(data.role).toBe('user');
      
      // Profile fields should be null initially
      expect(data.displayName).toBeNull();
      expect(data.bio).toBeNull();
      expect(data.avatar).toBeNull();
      expect(data.location).toBeNull();
      expect(data.website).toBeNull();
    });

    test('✅ Missing token → 401', async () => {
      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 'Content-Type': 'application/json' }
        // No Authorization header
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/unauthorized|token|missing/i);
    });

    test('✅ Expired token → 401', async () => {
      // Create an expired token
      const expiredToken = jwt.sign(
        { userId: userId, username: testUser.username },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '-1h' } // Expired 1 hour ago
      );

      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 
          'Authorization': `Bearer ${expiredToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/expired|invalid|token/i);
    });

    test('✅ Malformed token → 401', async () => {
      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 
          'Authorization': 'Bearer invalid.token.here',
          'Content-Type': 'application/json'
        }
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/invalid|malformed|token/i);
    });
  });

  describe('✏️ PUT /user/update CHECKPOINTS', () => {
    const allowedFields = {
      displayName: 'John Doe',
      bio: 'Software developer passionate about security',
      avatar: 'https://example.com/avatar.jpg',
      location: 'San Francisco, CA',
      website: 'https://johndoe.dev'
    };

    const disallowedFields = {
      role: 'admin',
      password: 'NewPassword123!',
      username: 'hackedusername',
      id: 999999,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    test('✅ Updates allowed fields only', async () => {
      const updateRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'PUT',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(allowedFields)
      });

      const response = await profilePUT(updateRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.message).toMatch(/updated|success/i);

      // Verify fields were updated in database
      const updatedUser = await prisma.user.findUnique({
        where: { id: userId },
        include: { profile: true }
      });

      expect(updatedUser.profile.displayName).toBe(allowedFields.displayName);
      expect(updatedUser.profile.bio).toBe(allowedFields.bio);
      expect(updatedUser.profile.avatar).toBe(allowedFields.avatar);
      expect(updatedUser.profile.location).toBe(allowedFields.location);
      expect(updatedUser.profile.website).toBe(allowedFields.website);
    });

    test('✅ Disallowed fields ignored (role, password)', async () => {
      // Get original user data
      const originalUser = await prisma.user.findUnique({
        where: { id: userId }
      });

      const maliciousUpdate = {
        ...allowedFields,
        ...disallowedFields,
        displayName: 'Updated Display Name' // This should work
      };

      const updateRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'PUT',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(maliciousUpdate)
      });

      const response = await profilePUT(updateRequest);
      expect(response.status).toBe(200);

      // Verify disallowed fields were NOT updated
      const updatedUser = await prisma.user.findUnique({
        where: { id: userId },
        include: { profile: true }
      });

      expect(updatedUser.role).toBe(originalUser.role); // Should remain 'user'
      expect(updatedUser.password).toBe(originalUser.password); // Should remain unchanged
      expect(updatedUser.username).toBe(originalUser.username); // Should remain unchanged
      expect(updatedUser.id).toBe(originalUser.id); // Should remain unchanged

      // But allowed field should be updated
      expect(updatedUser.profile.displayName).toBe('Updated Display Name');
    });

    test('✅ Upserts profile if missing', async () => {
      // Create a new user without profile
      const newTestUser = {
        username: `noprofile_${Date.now()}`,
        password: 'StrongPass123!@#'
      };

      // Signup new user
      const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newTestUser)
      });
      await signupPOST(signupRequest);

      // Login to get token
      const loginRequest = new Request('http://localhost:3000/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newTestUser)
      });
      
      const loginResponse = await loginPOST(loginRequest);
      const loginData = await loginResponse.json();
      const newUserToken = loginData.access;

      // Verify no profile exists initially
      const newUserId = jwt.decode(newUserToken).userId;
      const userBeforeUpdate = await prisma.user.findUnique({
        where: { id: newUserId },
        include: { profile: true }
      });
      expect(userBeforeUpdate.profile).toBeNull();

      // Update profile (should create/upsert)
      const updateRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'PUT',
        headers: { 
          'Authorization': `Bearer ${newUserToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          displayName: 'New User Profile',
          bio: 'This profile was created via upsert'
        })
      });

      const response = await profilePUT(updateRequest);
      expect(response.status).toBe(200);

      // Verify profile was created
      const userAfterUpdate = await prisma.user.findUnique({
        where: { id: newUserId },
        include: { profile: true }
      });
      
      expect(userAfterUpdate.profile).toBeTruthy();
      expect(userAfterUpdate.profile.displayName).toBe('New User Profile');
      expect(userAfterUpdate.profile.bio).toBe('This profile was created via upsert');

      // Cleanup
      await prisma.user.delete({ where: { id: newUserId } });
    });

    test('✅ Validates field lengths and formats', async () => {
      const invalidData = {
        displayName: 'A'.repeat(256), // Too long
        bio: 'B'.repeat(1001), // Too long
        website: 'not-a-valid-url', // Invalid URL format
        avatar: 'also-not-a-url' // Invalid URL format
      };

      const updateRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'PUT',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(invalidData)
      });

      const response = await profilePUT(updateRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data.error).toMatch(/validation|invalid|length|format/i);
    });

    test('✅ Requires authentication for updates', async () => {
      const updateRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ displayName: 'Unauthorized Update' })
      });

      const response = await profilePUT(updateRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data.error).toMatch(/unauthorized|token|missing/i);
    });
  });

  describe('🔒 SECURITY VALIDATION', () => {
    test('✅ Profile data does not expose sensitive information', async () => {
      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      // Should NOT contain sensitive fields
      expect(data).not.toHaveProperty('password');
      expect(data).not.toHaveProperty('passwordHash');
      expect(data).not.toHaveProperty('refreshTokens');
      expect(data).not.toHaveProperty('sessions');
      expect(data).not.toHaveProperty('passwordHistory');
      expect(data).not.toHaveProperty('twoFactorSecret');
    });

    test('✅ Cannot access other users profiles', async () => {
      // Create another user
      const otherUser = {
        username: `otheruser_${Date.now()}`,
        password: 'StrongPass123!@#'
      };

      const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(otherUser)
      });
      await signupPOST(signupRequest);

      // Try to access with original user's token (should only get own profile)
      const profileRequest = new Request('http://localhost:3000/api/user/me', {
        method: 'GET',
        headers: { 
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await profileGET(profileRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.username).toBe(testUser.username); // Should be original user, not other user

      // Cleanup
      await prisma.user.deleteMany({
        where: { username: otherUser.username }
      });
    });
  });
});