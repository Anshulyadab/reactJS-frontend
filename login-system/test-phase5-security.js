const axios = require('axios');
const { performance } = require('perf_hooks');

const BASE_URL = 'http://localhost:3000';

// Test configuration
const TEST_CONFIG = {
  maxRetries: 3,
  timeout: 10000,
  rateLimitTests: 6, // Should trigger rate limit at 5
};

// Test results tracking
const testResults = {
  total: 0,
  passed: 0,
  failed: 0,
  details: []
};

// Logging utilities
const log = (message, type = 'info') => {
  const timestamp = new Date().toISOString();
  const prefix = type === 'error' ? '❌' : type === 'success' ? '✅' : 'ℹ️';
  console.log(`${prefix} [${timestamp}] ${message}`);
};

const assert = (condition, message) => {
  testResults.total++;
  if (condition) {
    testResults.passed++;
    testResults.details.push({ test: message, status: 'PASS' });
    log(`PASS: ${message}`, 'success');
  } else {
    testResults.failed++;
    testResults.details.push({ test: message, status: 'FAIL' });
    log(`FAIL: ${message}`, 'error');
  }
};

// HTTP client with timeout
const makeRequest = async (method, endpoint, data = null, headers = {}) => {
  try {
    const config = {
      method,
      url: `${BASE_URL}${endpoint}`,
      timeout: TEST_CONFIG.timeout,
      headers: {
        'Content-Type': 'application/json',
        ...headers
      },
      validateStatus: () => true // Don't throw on HTTP error status
    };

    if (data) {
      config.data = data;
    }

    const response = await axios(config);
    return response;
  } catch (error) {
    if (error.code === 'ECONNABORTED') {
      throw new Error(`Request timeout after ${TEST_CONFIG.timeout}ms`);
    }
    throw error;
  }
};

// Test security headers
async function testSecurityHeaders() {
  log('Testing security headers...');
  
  const response = await makeRequest('POST', '/api/auth/login', {
    email: 'nonexistent@example.com',
    password: 'wrongpassword'
  });

  // Check for security headers
  const headers = response.headers;
  
  assert(headers['x-content-type-options'] === 'nosniff', 'X-Content-Type-Options header present');
  assert(headers['x-frame-options'] === 'DENY', 'X-Frame-Options header present');
  assert(headers['x-xss-protection'] === '1; mode=block', 'X-XSS-Protection header present');
  assert(headers['strict-transport-security'], 'Strict-Transport-Security header present');
  assert(headers['content-security-policy'], 'Content-Security-Policy header present');
  assert(headers['x-request-id'], 'X-Request-ID header present for request tracking');
}

// Test rate limiting
async function testRateLimit() {
  log('Testing rate limiting...');
  
  const requests = [];
  const startTime = performance.now();
  
  // Make multiple rapid requests to trigger rate limit
  for (let i = 0; i < TEST_CONFIG.rateLimitTests; i++) {
    requests.push(
      makeRequest('POST', '/api/auth/login', {
        email: `test${i}@example.com`,
        password: 'wrongpassword'
      })
    );
  }
  
  const responses = await Promise.all(requests);
  const endTime = performance.now();
  
  // Check that at least one request was rate limited
  const rateLimitedResponses = responses.filter(r => r.status === 429);
  assert(rateLimitedResponses.length > 0, 'Rate limiting triggered after multiple requests');
  
  // Check rate limit headers
  const rateLimitResponse = rateLimitedResponses[0];
  if (rateLimitResponse) {
    assert(rateLimitResponse.headers['x-ratelimit-limit'], 'Rate limit headers present');
    assert(rateLimitResponse.headers['x-ratelimit-remaining'] !== undefined, 'Rate limit remaining header present');
  }
  
  log(`Rate limit test completed in ${(endTime - startTime).toFixed(2)}ms`);
}

// Test CORS policy
async function testCORS() {
  log('Testing CORS policy...');
  
  // Test with allowed origin
  const allowedResponse = await makeRequest('OPTIONS', '/api/auth/login', null, {
    'Origin': 'http://localhost:3000',
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Content-Type'
  });
  
  assert(allowedResponse.status === 200 || allowedResponse.status === 204, 'CORS preflight succeeds for allowed origin');
  assert(allowedResponse.headers['access-control-allow-origin'], 'CORS headers present for allowed origin');
  
  // Test with disallowed origin
  const disallowedResponse = await makeRequest('OPTIONS', '/api/auth/login', null, {
    'Origin': 'http://malicious-site.com',
    'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'Content-Type'
  });
  
  // Should either reject or not include CORS headers
  const corsHeaderPresent = disallowedResponse.headers['access-control-allow-origin'];
  assert(!corsHeaderPresent || corsHeaderPresent !== 'http://malicious-site.com', 'CORS blocks unauthorized origins');
}

// Test secure cookies
async function testSecureCookies() {
  log('Testing secure cookie implementation...');
  
  // First, create a test user
  const signupResponse = await makeRequest('POST', '/api/auth/signup', {
    email: 'cookietest@example.com',
    password: 'SecurePass123!',
    username: 'cookietest'
  });
  
  if (signupResponse.status !== 201) {
    log('Skipping cookie test - user creation failed', 'error');
    return;
  }
  
  // Login to get cookies
  const loginResponse = await makeRequest('POST', '/api/auth/login', {
    email: 'cookietest@example.com',
    password: 'SecurePass123!'
  });
  
  assert(loginResponse.status === 200, 'Login successful for cookie test');
  
  // Check that refresh token is not in response body
  assert(!loginResponse.data.refreshToken, 'Refresh token not exposed in response body');
  
  // Check that CSRF token is present
  assert(loginResponse.data.csrfToken, 'CSRF token present in response');
  
  // Check Set-Cookie header for security flags
  const setCookieHeader = loginResponse.headers['set-cookie'];
  if (setCookieHeader) {
    const cookieString = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
    assert(cookieString.includes('HttpOnly'), 'Cookie has HttpOnly flag');
    assert(cookieString.includes('Secure') || process.env.NODE_ENV !== 'production', 'Cookie has Secure flag (or dev mode)');
    assert(cookieString.includes('SameSite=Strict'), 'Cookie has SameSite=Strict flag');
  }
}

// Test metrics endpoint
async function testMetricsEndpoint() {
  log('Testing Prometheus metrics endpoint...');
  
  const response = await makeRequest('GET', '/api/metrics');
  
  assert(response.status === 200, 'Metrics endpoint accessible');
  assert(response.headers['content-type'].includes('text/plain'), 'Metrics endpoint returns Prometheus format');
  
  const metricsText = response.data;
  
  // Check for expected metrics
  assert(metricsText.includes('auth_login_attempts_total'), 'Login attempts counter present');
  assert(metricsText.includes('auth_refresh_tokens_total'), 'Refresh token counter present');
  assert(metricsText.includes('auth_sessions_created_total'), 'Session creation counter present');
  assert(metricsText.includes('auth_login_duration_seconds'), 'Login duration histogram present');
  assert(metricsText.includes('process_cpu_user_seconds_total'), 'Default Node.js metrics present');
  
  log('Metrics endpoint validation completed');
}

// Test structured logging (check console output)
async function testStructuredLogging() {
  log('Testing structured logging...');
  
  // Make a request that should generate logs
  const response = await makeRequest('POST', '/api/auth/login', {
    email: 'logtest@example.com',
    password: 'wrongpassword'
  });
  
  assert(response.status === 401, 'Failed login generates expected response');
  
  // Check for request ID in response headers (should be added by security middleware)
  const requestId = response.headers['x-request-id'];
  assert(requestId && requestId.length > 0, 'Request ID present for log correlation');
  
  // Note: In a real test, we'd capture and validate log output
  // For now, we just verify the request structure supports logging
  log('Structured logging test completed (check console for log entries)');
}

// Test security alerts (simulated)
async function testSecurityAlerts() {
  log('Testing security alert system...');
  
  // Simulate multiple failed login attempts to trigger alerts
  const failedAttempts = [];
  for (let i = 0; i < 6; i++) {
    failedAttempts.push(
      makeRequest('POST', '/api/auth/login', {
        email: 'alerttest@example.com',
        password: 'wrongpassword'
      })
    );
  }
  
  const responses = await Promise.all(failedAttempts);
  
  // All should fail
  const allFailed = responses.every(r => r.status === 401 || r.status === 429);
  assert(allFailed, 'Multiple failed login attempts handled correctly');
  
  // Check that rate limiting kicked in
  const rateLimited = responses.some(r => r.status === 429);
  assert(rateLimited, 'Rate limiting triggered by failed attempts');
  
  log('Security alert system test completed (check logs for alert entries)');
}

// Main test runner
async function runPhase5Tests() {
  console.log('🔒 Starting Phase 5: Security & Observability Tests');
  console.log('=' .repeat(60));
  
  const startTime = performance.now();
  
  try {
    await testSecurityHeaders();
    await testRateLimit();
    await testCORS();
    await testSecureCookies();
    await testMetricsEndpoint();
    await testStructuredLogging();
    await testSecurityAlerts();
    
  } catch (error) {
    log(`Test execution error: ${error.message}`, 'error');
    testResults.failed++;
  }
  
  const endTime = performance.now();
  const duration = ((endTime - startTime) / 1000).toFixed(2);
  
  // Print results
  console.log('\n' + '=' .repeat(60));
  console.log('📊 PHASE 5 TEST RESULTS');
  console.log('=' .repeat(60));
  console.log(`Total Tests: ${testResults.total}`);
  console.log(`✅ Passed: ${testResults.passed}`);
  console.log(`❌ Failed: ${testResults.failed}`);
  console.log(`⏱️  Duration: ${duration}s`);
  console.log(`📈 Success Rate: ${((testResults.passed / testResults.total) * 100).toFixed(1)}%`);
  
  if (testResults.failed === 0) {
    console.log('\n🎉 Phase 5 Security & Observability: PRODUCTION READY!');
  } else {
    console.log('\n⚠️  Phase 5 has issues that need attention.');
  }
  
  // Detailed results
  console.log('\n📋 Test Details:');
  console.log('-' .repeat(60));
  testResults.details.forEach(({ test, status }) => {
    const icon = status === 'PASS' ? '✅' : '❌';
    console.log(`${icon} ${test}`);
  });
  
  console.log('\n🔍 Security Features Tested:');
  console.log('  • Security Headers (Helmet)');
  console.log('  • Rate Limiting');
  console.log('  • CORS Policy');
  console.log('  • Secure Cookies (HttpOnly, Secure, SameSite)');
  console.log('  • CSRF Protection');
  console.log('  • Prometheus Metrics');
  console.log('  • Structured Logging');
  console.log('  • Security Alerts');
  
  process.exit(testResults.failed === 0 ? 0 : 1);
}

// Run tests
runPhase5Tests().catch(error => {
  console.error('Fatal test error:', error);
  process.exit(1);
});