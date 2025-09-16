#!/usr/bin/env node

/**
 * Phase 4 Validation Test Script
 * Tests Admin Panel + Policies according to the test matrix
 */

const fetch = require('node-fetch');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcrypt');

// Make fetch available globally for Node.js
if (!globalThis.fetch) {
  globalThis.fetch = fetch;
}

const prisma = new PrismaClient();
const BASE_URL = 'http://localhost:3000';

// Test results tracking
const results = {
  passed: 0,
  failed: 0,
  tests: []
};

function log(message, type = 'info') {
  const colors = {
    info: '\x1b[36m',    // cyan
    success: '\x1b[32m', // green
    error: '\x1b[31m',   // red
    warning: '\x1b[33m', // yellow
    reset: '\x1b[0m'
  };
  console.log(`${colors[type]}${message}${colors.reset}`);
}

function assert(condition, testName, expected, actual) {
  if (condition) {
    results.passed++;
    results.tests.push({ name: testName, status: 'PASS', expected, actual });
    log(`✅ PASS: ${testName}`, 'success');
  } else {
    results.failed++;
    results.tests.push({ name: testName, status: 'FAIL', expected, actual });
    log(`❌ FAIL: ${testName} - Expected: ${expected}, Got: ${actual}`, 'error');
  }
}

async function setupTestData() {
  log('🔧 Setting up test data...', 'info');
  
  // Clean up existing data
  await prisma.auditLog.deleteMany();
  await prisma.session.deleteMany();
  await prisma.refreshToken.deleteMany();
  await prisma.passwordHistory.deleteMany();
  await prisma.user.deleteMany();

  // Create test users
  const hashedPassword = await bcrypt.hash('TestPassword123!', 10);
  
  const adminUser = await prisma.user.create({
    data: {
      username: 'testadmin',
      email: 'admin@test.com',
      password: hashedPassword,
      role: 'ADMIN'
    }
  });

  const regularUser = await prisma.user.create({
    data: {
      username: 'testuser',
      email: 'user@test.com',
      password: hashedPassword,
      role: 'USER'
    }
  });

  // Create sessions for testing
  await prisma.session.create({
    data: {
      userId: regularUser.id,
      jti: 'user-session-1',
      userAgent: 'Test Browser',
      ipAddress: '127.0.0.1'
    }
  });

  await prisma.session.create({
    data: {
      userId: adminUser.id,
      jti: 'admin-session-1',
      userAgent: 'Test Browser',
      ipAddress: '127.0.0.1'
    }
  });

  return { adminUser, regularUser };
}

async function getAuthTokens(username, password) {
  const { default: fetch } = await import('node-fetch');
  const response = await fetch(`${BASE_URL}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  
  if (response.ok) {
    const data = await response.json();
    return data.accessToken;
  }
  throw new Error(`Failed to get token for ${username}`);
}

async function testAdminRBAC(adminToken, userToken) {
  log('\n🔐 Testing Admin RBAC...', 'info');
  const { default: fetch } = await import('node-fetch');

  // Test 1: User gets 403 for admin endpoint
  const userResponse = await fetch(`${BASE_URL}/api/admin/users`, {
    headers: { 'Authorization': `Bearer ${userToken}` }
  });
  assert(userResponse.status === 403, 'User access to admin endpoint', '403', userResponse.status);

  // Test 2: Admin gets 200 for admin endpoint
  const adminResponse = await fetch(`${BASE_URL}/api/admin/users`, {
    headers: { 'Authorization': `Bearer ${adminToken}` }
  });
  assert(adminResponse.status === 200, 'Admin access to admin endpoint', '200', adminResponse.status);

  if (adminResponse.ok) {
    const data = await adminResponse.json();
    assert(Array.isArray(data.users), 'Admin endpoint returns user array', 'array', typeof data.users);
    assert(data.users.length >= 2, 'Admin endpoint returns test users', '>=2 users', `${data.users.length} users`);
  }
}

async function testAdminPromote(adminToken, regularUser) {
  log('\n⬆️ Testing Admin Promote...', 'info');

  const response = await fetch(`${BASE_URL}/api/admin/users/${regularUser.id}/promote`, {
    method: 'PUT',
    headers: { 
      'Authorization': `Bearer ${adminToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ role: 'ADMIN' })
  });

  assert(response.status === 200, 'Admin promote user', '200', response.status);

  // Check if role was updated in DB
  const updatedUser = await prisma.user.findUnique({
    where: { id: regularUser.id }
  });
  assert(updatedUser.role === 'ADMIN', 'User role updated in DB', 'ADMIN', updatedUser.role);

  // Check audit log
  const auditLog = await prisma.auditLog.findFirst({
    where: {
      action: 'ADMIN_PROMOTE_USER'
    }
  });
  assert(auditLog !== null, 'Audit log created for promotion', 'exists', auditLog ? 'exists' : 'missing');
}

async function testAdminDelete(adminToken, regularUser) {
  log('\n🗑️ Testing Admin Delete...', 'info');

  // Create a user to delete
  const userToDelete = await prisma.user.create({
    data: {
      username: 'deleteme',
      email: 'delete@test.com',
      password: await bcrypt.hash('TestPassword123!', 10),
      role: 'USER'
    }
  });

  const response = await fetch(`${BASE_URL}/api/admin/users/${userToDelete.id}`, {
    method: 'DELETE',
    headers: { 'Authorization': `Bearer ${adminToken}` }
  });

  assert(response.status === 200, 'Admin delete user', '200', response.status);

  // Check if user was deleted
  const deletedUser = await prisma.user.findUnique({
    where: { id: userToDelete.id }
  });
  assert(deletedUser === null, 'User deleted from DB', 'null', deletedUser ? 'exists' : 'null');

  // Check audit log
  const auditLog = await prisma.auditLog.findFirst({
    where: {
      action: 'ADMIN_DELETE_USER'
    }
  });
  assert(auditLog !== null, 'Audit log created for deletion', 'exists', auditLog ? 'exists' : 'missing');
}

async function testAdminSessions(adminToken, userToken) {
  log('\n📋 Testing Admin Sessions...', 'info');

  // Test 1: User gets 403 for admin sessions endpoint
  const userResponse = await fetch(`${BASE_URL}/api/admin/sessions`, {
    headers: { 'Authorization': `Bearer ${userToken}` }
  });
  assert(userResponse.status === 403, 'User access to admin sessions', '403', userResponse.status);

  // Test 2: Admin gets session list
  const adminResponse = await fetch(`${BASE_URL}/api/admin/sessions`, {
    headers: { 'Authorization': `Bearer ${adminToken}` }
  });
  assert(adminResponse.status === 200, 'Admin access to sessions', '200', adminResponse.status);

  if (adminResponse.ok) {
    const data = await adminResponse.json();
    assert(Array.isArray(data.sessions), 'Admin sessions returns array', 'array', typeof data.sessions);
  }
}

async function testPasswordPolicies(userToken, regularUser) {
  log('\n🔒 Testing Password Policies...', 'info');

  // Test 1: Weak password rejection
  const weakResponse = await fetch(`${BASE_URL}/api/auth/change-password`, {
    method: 'PUT',
    headers: { 
      'Authorization': `Bearer ${userToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      currentPassword: 'TestPassword123!',
      newPassword: '123'
    })
  });
  assert(weakResponse.status === 400, 'Weak password rejected', '400', weakResponse.status);

  // Test 2: Password reuse rejection
  const reuseResponse = await fetch(`${BASE_URL}/api/auth/change-password`, {
    method: 'PUT',
    headers: { 
      'Authorization': `Bearer ${userToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      currentPassword: 'TestPassword123!',
      newPassword: 'TestPassword123!' // Same password
    })
  });
  assert(reuseResponse.status === 400, 'Password reuse rejected', '400', reuseResponse.status);

  // Test 3: Strong new password accepted
  const strongResponse = await fetch(`${BASE_URL}/api/auth/change-password`, {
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
  assert(strongResponse.status === 200, 'Strong new password accepted', '200', strongResponse.status);

  // Check password history
  const historyCount = await prisma.passwordHistory.count({
    where: { userId: regularUser.id }
  });
  assert(historyCount >= 1, 'Password history updated', '>=1', historyCount);
}

async function testCLITools() {
  log('\n⚙️ Testing CLI Tools...', 'info');

  const { exec } = require('child_process');
  const { promisify } = require('util');
  const execAsync = promisify(exec);

  try {
    // Create a test user for CLI operations
    const cliTestUser = await prisma.user.create({
      data: {
        username: 'clitest',
        email: 'cli@test.com',
        password: await bcrypt.hash('TestPassword123!', 10),
        role: 'USER'
      }
    });

    // Test CLI promote
    try {
      await execAsync(`node cli/admin.js promote ${cliTestUser.username}`);
      const promotedUser = await prisma.user.findUnique({
        where: { id: cliTestUser.id }
      });
      assert(promotedUser.role === 'ADMIN', 'CLI promote updates role', 'ADMIN', promotedUser.role);
    } catch (error) {
      log(`CLI promote test failed: ${error.message}`, 'warning');
      assert(false, 'CLI promote command', 'success', 'failed');
    }

    // Test CLI reset password
    try {
      await execAsync(`node cli/admin.js reset-password ${cliTestUser.username} "NewCLIPassword123!"`);
      const updatedUser = await prisma.user.findUnique({
        where: { id: cliTestUser.id }
      });
      const isPasswordValid = await bcrypt.compare('NewCLIPassword123!', updatedUser.password);
      assert(isPasswordValid, 'CLI reset password updates hash', 'true', isPasswordValid);
    } catch (error) {
      log(`CLI reset password test failed: ${error.message}`, 'warning');
      assert(false, 'CLI reset password command', 'success', 'failed');
    }

    // Test CLI revoke sessions
    await prisma.session.create({
      data: {
        userId: cliTestUser.id,
        jti: 'cli-test-session',
        userAgent: 'Test',
        ipAddress: '127.0.0.1'
      }
    });

    try {
      await execAsync(`node cli/admin.js revoke-sessions ${cliTestUser.username}`);
      const sessions = await prisma.session.findMany({
        where: { userId: cliTestUser.id }
      });
      const allRevoked = sessions.every(s => s.revoked);
      assert(allRevoked, 'CLI revoke sessions marks all as revoked', 'true', allRevoked);
    } catch (error) {
      log(`CLI revoke sessions test failed: ${error.message}`, 'warning');
      assert(false, 'CLI revoke sessions command', 'success', 'failed');
    }

  } catch (error) {
    log(`CLI tests setup failed: ${error.message}`, 'error');
  }
}

async function printResults() {
  log('\n📊 Test Results Summary', 'info');
  log('='.repeat(50), 'info');
  
  results.tests.forEach(test => {
    const status = test.status === 'PASS' ? '✅' : '❌';
    log(`${status} ${test.name}`, test.status === 'PASS' ? 'success' : 'error');
  });

  log('\n📈 Overall Results:', 'info');
  log(`✅ Passed: ${results.passed}`, 'success');
  log(`❌ Failed: ${results.failed}`, results.failed > 0 ? 'error' : 'success');
  log(`📊 Total: ${results.passed + results.failed}`, 'info');
  
  const successRate = ((results.passed / (results.passed + results.failed)) * 100).toFixed(1);
  log(`🎯 Success Rate: ${successRate}%`, successRate >= 90 ? 'success' : 'warning');

  if (results.failed === 0) {
    log('\n🎉 ALL TESTS PASSED! Phase 4 is ready for production.', 'success');
  } else {
    log('\n⚠️ Some tests failed. Please review and fix issues before proceeding.', 'warning');
  }
}

async function main() {
  try {
    log('🚀 Starting Phase 4 Validation Tests...', 'info');
    log('Testing: Admin Panel + Policies', 'info');
    
    // Setup
    const { adminUser, regularUser } = await setupTestData();
    
    // Get auth tokens
    const adminToken = await getAuthTokens('testadmin', 'TestPassword123!');
    const userToken = await getAuthTokens('testuser', 'TestPassword123!');
    
    // Run all tests
    await testAdminRBAC(adminToken, userToken);
    await testAdminPromote(adminToken, regularUser);
    await testAdminDelete(adminToken, regularUser);
    await testAdminSessions(adminToken, userToken);
    await testPasswordPolicies(userToken, regularUser);
    await testCLITools();
    
    // Print results
    await printResults();
    
  } catch (error) {
    log(`❌ Test execution failed: ${error.message}`, 'error');
    console.error(error);
  } finally {
    await prisma.$disconnect();
  }
}

// Run tests
main().catch(console.error);