const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcrypt');

const prisma = new PrismaClient();

// Test configuration
const BASE_URL = 'http://localhost:3000';
const TEST_USERS = {
  admin: { username: 'admin_test', email: 'admin@test.com', password: 'AdminPass123!', role: 'ADMIN' },
  user: { username: 'user_test', email: 'user@test.com', password: 'UserPass123!', role: 'USER' }
};

// Test results tracking
const results = {
  passed: 0,
  failed: 0,
  tests: []
};

// Logging utilities
function log(message, type = 'info') {
  const colors = {
    info: '\x1b[36m',    // Cyan
    success: '\x1b[32m', // Green
    warning: '\x1b[33m', // Yellow
    error: '\x1b[31m',   // Red
    reset: '\x1b[0m'     // Reset
  };
  console.log(`${colors[type]}${message}${colors.reset}`);
}

function assert(condition, testName, expected, actual) {
  const passed = condition;
  results.tests.push({ name: testName, passed, expected, actual });
  
  if (passed) {
    results.passed++;
    log(`  ✅ ${testName}`, 'success');
  } else {
    results.failed++;
    log(`  ❌ ${testName} (Expected: ${expected}, Got: ${actual})`, 'error');
  }
}

// HTTP request helper with dynamic fetch import
async function makeRequest(url, options = {}) {
  const { default: fetch } = await import('node-fetch');
  
  const defaultOptions = {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers
    }
  };
  
  const response = await fetch(url, { ...defaultOptions, ...options });
  
  let data;
  try {
    data = await response.json();
  } catch (e) {
    data = await response.text();
  }
  
  return {
    status: response.status,
    data,
    headers: response.headers
  };
}

// Authentication helper
async function getAuthToken(email, password) {
  try {
    const response = await makeRequest(`${BASE_URL}/api/auth/login`, {
      method: 'POST',
      body: JSON.stringify({ email, password })
    });
    
    if (response.status === 200 && response.data.accessToken) {
      return response.data.accessToken;
    }
    
    log(`Login failed for ${email}: ${JSON.stringify(response.data)}`, 'warning');
    return null;
  } catch (error) {
    log(`Login error for ${email}: ${error.message}`, 'error');
    return null;
  }
}

// Setup test users
async function setupTestUsers() {
  log('\n🔧 Setting up test users...', 'info');
  
  // Clean up existing test users
  await prisma.user.deleteMany({
    where: {
      email: { in: Object.values(TEST_USERS).map(u => u.email) }
    }
  });
  
  // Create test users
  for (const [key, userData] of Object.entries(TEST_USERS)) {
    const hashedPassword = await bcrypt.hash(userData.password, 10);
    
    await prisma.user.create({
      data: {
        username: userData.username,
        email: userData.email,
        password: hashedPassword,
        role: userData.role
      }
    });
    
    log(`  Created ${key} user: ${userData.email}`, 'success');
  }
}

// Test Admin RBAC - List Users
async function testAdminListUsers() {
  log('\n👥 Testing Admin List Users API...', 'info');
  
  // Get auth tokens
  const adminToken = await getAuthToken(TEST_USERS.admin.email, TEST_USERS.admin.password);
  const userToken = await getAuthToken(TEST_USERS.user.email, TEST_USERS.user.password);
  
  // Test 1: Regular user should get 403
  try {
    const userResponse = await makeRequest(`${BASE_URL}/api/admin/users`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${userToken}`
      }
    });
    
    assert(
      userResponse.status === 403,
      'Regular user gets 403 for /api/admin/users',
      '403',
      userResponse.status.toString()
    );
  } catch (error) {
    assert(false, 'Regular user gets 403 for /api/admin/users', '403', 'error');
  }
  
  // Test 2: Admin should get 200 with user list
  try {
    const adminResponse = await makeRequest(`${BASE_URL}/api/admin/users`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${adminToken}`
      }
    });
    
    assert(
      adminResponse.status === 200,
      'Admin gets 200 for /api/admin/users',
      '200',
      adminResponse.status.toString()
    );
    
    if (adminResponse.status === 200) {
      const isArray = Array.isArray(adminResponse.data);
      assert(
        isArray,
        'Admin gets user array from /api/admin/users',
        'array',
        isArray ? 'array' : typeof adminResponse.data
      );
      
      if (isArray) {
        const hasUsers = adminResponse.data.length >= 2; // At least admin and user
        assert(
          hasUsers,
          'User list contains test users',
          '>=2 users',
          `${adminResponse.data.length} users`
        );
      }
    }
  } catch (error) {
    assert(false, 'Admin gets 200 for /api/admin/users', '200', 'error');
  }
}

// Test Admin RBAC - Promote User
async function testAdminPromoteUser() {
  log('\n⬆️ Testing Admin Promote User API...', 'info');
  
  // Create a test user to promote
  const testUserEmail = 'promote-test@test.com';
  const testUsername = 'promote_test';
  const hashedPassword = await bcrypt.hash('TestPass123!', 10);
  
  const testUser = await prisma.user.create({
    data: {
      username: testUsername,
      email: testUserEmail,
      password: hashedPassword,
      role: 'USER'
    }
  });
  
  const adminToken = await getAuthToken(TEST_USERS.admin.email, TEST_USERS.admin.password);
  
  try {
    const response = await makeRequest(`${BASE_URL}/api/admin/users/${testUser.id}/promote`, {
      method: 'PUT',
      headers: {
        'Authorization': `Bearer ${adminToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ role: 'ADMIN' })
    });
    
    assert(
      response.status === 200,
      'Admin can promote user',
      '200',
      response.status.toString()
    );
    
    // Verify role updated in database
    const updatedUser = await prisma.user.findUnique({
      where: { id: testUser.id }
    });
    
    assert(
      updatedUser.role === 'ADMIN',
      'User role updated to admin in DB',
      'ADMIN',
      updatedUser.role
    );
    
    // Check audit log entry
    const auditLog = await prisma.auditLog.findFirst({
      where: {
        action: 'ADMIN_PROMOTE_USER',
        userId: adminUser.id
      }
    });
    
    assert(
      auditLog !== null,
      'Audit log entry created for promotion',
      'exists',
      auditLog ? 'exists' : 'missing'
    );
    
  } catch (error) {
    assert(false, 'Admin can promote user', '200', 'error');
  }
  
  // Cleanup
  await prisma.user.delete({ where: { id: testUser.id } });
}

// Test Admin RBAC - Delete User
async function testAdminDeleteUser() {
  log('\n🗑️ Testing Admin Delete User API...', 'info');
  
  // Create a test user to delete
  const testUserEmail = 'delete-test@test.com';
  const testUsername = 'delete_test';
  const hashedPassword = await bcrypt.hash('TestPass123!', 10);
  
  const testUser = await prisma.user.create({
    data: {
      username: testUsername,
      email: testUserEmail,
      password: hashedPassword,
      role: 'USER'
    }
  });
  
  const adminToken = await getAuthToken(TEST_USERS.admin.email, TEST_USERS.admin.password);
  
  try {
    const response = await makeRequest(`${BASE_URL}/api/admin/users/${testUser.id}`, {
      method: 'DELETE',
      headers: {
        'Authorization': `Bearer ${adminToken}`
      }
    });
    
    assert(
      response.status === 200,
      'Admin can delete user',
      '200',
      response.status.toString()
    );
    
    // Verify user removed from database
    const deletedUser = await prisma.user.findUnique({
      where: { id: testUser.id }
    });
    
    assert(
      deletedUser === null,
      'User removed from database',
      'null',
      deletedUser ? 'exists' : 'null'
    );
    
    // Check audit log entry
    const auditLog = await prisma.auditLog.findFirst({
      where: {
        action: 'ADMIN_DELETE_USER',
        userId: adminUser.id
      }
    });
    
    assert(
      auditLog !== null,
      'Audit log entry created for deletion',
      'exists',
      auditLog ? 'exists' : 'missing'
    );
    
  } catch (error) {
    assert(false, 'Admin can delete user', '200', 'error');
    // Cleanup on error
    try {
      await prisma.user.delete({ where: { id: testUser.id } });
    } catch (e) {}
  }
}

// Test Admin RBAC - List Sessions
async function testAdminListSessions() {
  log('\n📋 Testing Admin List Sessions API...', 'info');
  
  const adminToken = await getAuthToken(TEST_USERS.admin.email, TEST_USERS.admin.password);
  const userToken = await getAuthToken(TEST_USERS.user.email, TEST_USERS.user.password);
  
  // Test 1: Regular user should get 403
  try {
    const userResponse = await makeRequest(`${BASE_URL}/api/admin/sessions`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${userToken}`
      }
    });
    
    assert(
      userResponse.status === 403,
      'Regular user gets 403 for /api/admin/sessions',
      '403',
      userResponse.status.toString()
    );
  } catch (error) {
    assert(false, 'Regular user gets 403 for /api/admin/sessions', '403', 'error');
  }
  
  // Test 2: Admin should get 200 with session list
  try {
    const adminResponse = await makeRequest(`${BASE_URL}/api/admin/sessions`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${adminToken}`
      }
    });
    
    assert(
      adminResponse.status === 200,
      'Admin gets 200 for /api/admin/sessions',
      '200',
      adminResponse.status.toString()
    );
    
    if (adminResponse.status === 200) {
      const isArray = Array.isArray(adminResponse.data);
      assert(
        isArray,
        'Admin gets session array from /api/admin/sessions',
        'array',
        isArray ? 'array' : typeof adminResponse.data
      );
    }
  } catch (error) {
    assert(false, 'Admin gets 200 for /api/admin/sessions', '200', 'error');
  }
}

// Print results
function printResults() {
  log('\n📈 HTTP API Test Results:', 'info');
  log(`✅ Passed: ${results.passed}`, 'success');
  log(`❌ Failed: ${results.failed}`, results.failed > 0 ? 'error' : 'success');
  log(`📊 Total: ${results.passed + results.failed}`, 'info');
  log(`🎯 Success Rate: ${((results.passed / (results.passed + results.failed)) * 100).toFixed(1)}%`, 'info');
  
  if (results.failed === 0) {
    log('\n🎉 ALL HTTP API TESTS PASSED! Admin endpoints are working correctly.', 'success');
  } else {
    log('\n⚠️ Some tests failed. Please check the admin API implementation.', 'warning');
  }
  
  // Print detailed test matrix
  log('\n📋 HTTP API Test Matrix Summary:', 'info');
  console.log('┌─────────────────────────────────────────────────────────┐');
  console.log('│ Endpoint                │ Method │ User │ Expected │ Status │');
  console.log('├─────────────────────────────────────────────────────────┤');
  
  const testMatrix = [
    ['GET /api/admin/users', 'User', '403', results.tests.find(t => t.name.includes('Regular user gets 403 for /api/admin/users'))?.passed ? '✅' : '❌'],
    ['GET /api/admin/users', 'Admin', '200', results.tests.find(t => t.name.includes('Admin gets 200 for /api/admin/users'))?.passed ? '✅' : '❌'],
    ['PUT /api/admin/users/:id/promote', 'Admin', '200', results.tests.find(t => t.name.includes('Admin can promote user'))?.passed ? '✅' : '❌'],
    ['DELETE /api/admin/users/:id', 'Admin', '200', results.tests.find(t => t.name.includes('Admin can delete user'))?.passed ? '✅' : '❌'],
    ['GET /api/admin/sessions', 'User', '403', results.tests.find(t => t.name.includes('Regular user gets 403 for /api/admin/sessions'))?.passed ? '✅' : '❌'],
    ['GET /api/admin/sessions', 'Admin', '200', results.tests.find(t => t.name.includes('Admin gets 200 for /api/admin/sessions'))?.passed ? '✅' : '❌']
  ];
  
  testMatrix.forEach(([endpoint, user, expected, status]) => {
    console.log(`│ ${endpoint.padEnd(23)} │ ${user.padEnd(6)} │ ${expected.padEnd(8)} │ ${status.padEnd(6)} │`);
  });
  
  console.log('└─────────────────────────────────────────────────────────┘');
}

// Main test runner
async function runTests() {
  try {
    log('🚀 Starting Phase 4 HTTP API Tests...', 'info');
    
    await setupTestUsers();
    await testAdminListUsers();
    await testAdminPromoteUser();
    await testAdminDeleteUser();
    await testAdminListSessions();
    
    printResults();
    
  } catch (error) {
    log(`\n💥 Test runner error: ${error.message}`, 'error');
    console.error(error);
  } finally {
    // Cleanup test users
    try {
      await prisma.user.deleteMany({
        where: {
          email: { in: Object.values(TEST_USERS).map(u => u.email) }
        }
      });
    } catch (e) {}
    
    await prisma.$disconnect();
  }
}

// Run tests
runTests();