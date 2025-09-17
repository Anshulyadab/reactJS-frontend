#!/usr/bin/env node

/**
 * 🧾 MASTER REGRESSION TEST RUNNER
 * 
 * This script automates the execution of all Phase 1-5 checklist tests
 * with different cadence options based on your testing needs:
 * 
 * ✅ COMMIT (short checks): Essential auth flows and basic functionality
 * ✅ DAILY (full regression): All endpoints, admin APIs, security features
 * ✅ WEEKLY (deep check): Alerts, logs, CLI commands, comprehensive validation
 * 
 * Usage:
 *   node scripts/regression-test-runner.js commit
 *   node scripts/regression-test-runner.js daily
 *   node scripts/regression-test-runner.js weekly
 *   node scripts/regression-test-runner.js all
 */

const { execSync, spawn } = require('child_process');
const path = require('path');
const fs = require('fs');

// ANSI color codes for beautiful output
const colors = {
  reset: '\x1b[0m',
  bright: '\x1b[1m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m'
};

// Test suite configurations
const testSuites = {
  commit: {
    name: '🚀 COMMIT CHECKS (Short)',
    description: 'Essential auth flows and basic functionality',
    tests: [
      '__tests__/01-health.test.js',
      '__tests__/phase1-core-auth-checklist.test.js',
      '__tests__/phase2-profile-checklist.test.js',
      '__tests__/03-sessions.test.js'
    ],
    timeout: '30s'
  },
  daily: {
    name: '📅 DAILY REGRESSION (Full)',
    description: 'All endpoints, admin APIs, security features',
    tests: [
      '__tests__/phase1-core-auth-checklist.test.js',
      '__tests__/phase2-profile-checklist.test.js',
      '__tests__/phase3-2fa-sessions-checklist.test.js',
      '__tests__/phase4-admin-policies-checklist.test.js',
      '__tests__/phase5-hardening-observability-checklist.test.js',
      '__tests__/04-2fa.test.js',
      '__tests__/05-admin.test.js',
      '__tests__/06-password-policies.test.js',
      '__tests__/07-security.test.js'
    ],
    timeout: '120s'
  },
  weekly: {
    name: '🔍 WEEKLY DEEP CHECK (Comprehensive)',
    description: 'Alerts, logs, CLI commands, comprehensive validation',
    tests: [
      '__tests__/phase1-core-auth-checklist.test.js',
      '__tests__/phase2-profile-checklist.test.js',
      '__tests__/phase3-2fa-sessions-checklist.test.js',
      '__tests__/phase4-admin-policies-checklist.test.js',
      '__tests__/phase5-hardening-observability-checklist.test.js',
      '__tests__/08-cli.test.js',
      '__tests__/09-metrics.test.js'
    ],
    timeout: '300s',
    includeManualChecks: true
  },
  all: {
    name: '🎯 ALL TESTS (Complete Suite)',
    description: 'Every single test file for maximum coverage',
    tests: 'all',
    timeout: '600s'
  }
};

// Manual checks for weekly deep validation
const manualChecks = [
  {
    name: '📊 Metrics Validation',
    description: 'Verify Prometheus metrics are properly exposed',
    command: 'curl -s http://localhost:3000/api/metrics | grep -E "(auth_logins_total|auth_failures_total|http_requests_total)"',
    expected: 'Should show counter metrics with values'
  },
  {
    name: '🚨 Alert System Check',
    description: 'Verify alert system is operational',
    command: 'node -e "const { PrismaClient } = require(\'@prisma/client\'); const prisma = new PrismaClient(); prisma.alert.count().then(count => console.log(`Alert count: ${count}`)).finally(() => prisma.$disconnect());"',
    expected: 'Should return alert count without errors'
  },
  {
    name: '📝 Audit Log Validation',
    description: 'Check audit log completeness',
    command: 'node -e "const { PrismaClient } = require(\'@prisma/client\'); const prisma = new PrismaClient(); prisma.auditLog.findMany({ take: 5, orderBy: { createdAt: \'desc\' } }).then(logs => console.log(`Recent audit logs: ${logs.length}`)).finally(() => prisma.$disconnect());"',
    expected: 'Should show recent audit log entries'
  }
];

class RegressionTestRunner {
  constructor() {
    this.startTime = Date.now();
    this.results = {
      passed: 0,
      failed: 0,
      skipped: 0,
      total: 0
    };
  }

  log(message, color = 'white') {
    console.log(`${colors[color]}${message}${colors.reset}`);
  }

  logHeader(message) {
    const border = '='.repeat(60);
    this.log(`\n${border}`, 'cyan');
    this.log(`${message}`, 'cyan');
    this.log(`${border}`, 'cyan');
  }

  logSection(message) {
    this.log(`\n${'─'.repeat(40)}`, 'blue');
    this.log(`${message}`, 'blue');
    this.log(`${'─'.repeat(40)}`, 'blue');
  }

  async runTestSuite(suiteName) {
    const suite = testSuites[suiteName];
    if (!suite) {
      this.log(`❌ Unknown test suite: ${suiteName}`, 'red');
      process.exit(1);
    }

    this.logHeader(`${suite.name}`);
    this.log(`📝 ${suite.description}`, 'yellow');
    this.log(`⏱️  Timeout: ${suite.timeout}`, 'yellow');

    // Get test files to run
    let testFiles = [];
    if (suite.tests === 'all') {
      testFiles = this.getAllTestFiles();
    } else {
      testFiles = suite.tests.filter(testFile => this.testFileExists(testFile));
    }

    if (testFiles.length === 0) {
      this.log('⚠️  No test files found to run', 'yellow');
      return;
    }

    this.log(`\n🧪 Running ${testFiles.length} test files...`, 'bright');

    // Run tests
    for (const testFile of testFiles) {
      await this.runSingleTest(testFile, suite.timeout);
    }

    // Run manual checks for weekly suite
    if (suite.includeManualChecks) {
      await this.runManualChecks();
    }

    this.printSummary(suiteName);
  }

  getAllTestFiles() {
    const testDir = path.join(process.cwd(), '__tests__');
    if (!fs.existsSync(testDir)) {
      return [];
    }

    return fs.readdirSync(testDir)
      .filter(file => file.endsWith('.test.js'))
      .map(file => `__tests__/${file}`)
      .sort();
  }

  testFileExists(testFile) {
    const fullPath = path.join(process.cwd(), testFile);
    return fs.existsSync(fullPath);
  }

  async runSingleTest(testFile, timeout) {
    this.logSection(`🧪 ${testFile}`);
    
    try {
      const startTime = Date.now();
      
      // Run Jest for specific test file
      const command = `npm test -- "${testFile}" --verbose --no-coverage --testTimeout=${this.parseTimeout(timeout)}`;
      
      execSync(command, {
        stdio: 'inherit',
        timeout: this.parseTimeout(timeout) + 10000 // Add 10s buffer
      });

      const duration = Date.now() - startTime;
      this.log(`✅ PASSED (${duration}ms)`, 'green');
      this.results.passed++;
      
    } catch (error) {
      this.log(`❌ FAILED`, 'red');
      this.log(`Error: ${error.message}`, 'red');
      this.results.failed++;
    }
    
    this.results.total++;
  }

  async runManualChecks() {
    this.logSection('🔍 Manual Validation Checks');
    
    for (const check of manualChecks) {
      this.log(`\n📋 ${check.name}`, 'cyan');
      this.log(`   ${check.description}`, 'white');
      
      try {
        const output = execSync(check.command, { 
          encoding: 'utf8',
          timeout: 30000 
        });
        
        this.log(`✅ Output: ${output.trim()}`, 'green');
        this.log(`   Expected: ${check.expected}`, 'yellow');
        
      } catch (error) {
        this.log(`❌ Failed: ${error.message}`, 'red');
        this.log(`   Expected: ${check.expected}`, 'yellow');
      }
    }
  }

  parseTimeout(timeoutStr) {
    const match = timeoutStr.match(/(\d+)([sm])/);
    if (!match) return 30000; // Default 30s
    
    const value = parseInt(match[1]);
    const unit = match[2];
    
    return unit === 's' ? value * 1000 : value * 60 * 1000;
  }

  printSummary(suiteName) {
    const duration = Date.now() - this.startTime;
    const durationStr = `${(duration / 1000).toFixed(2)}s`;
    
    this.logHeader('📊 TEST SUMMARY');
    
    this.log(`Suite: ${testSuites[suiteName].name}`, 'cyan');
    this.log(`Duration: ${durationStr}`, 'cyan');
    this.log(`Total Tests: ${this.results.total}`, 'white');
    this.log(`✅ Passed: ${this.results.passed}`, 'green');
    this.log(`❌ Failed: ${this.results.failed}`, 'red');
    this.log(`⏭️  Skipped: ${this.results.skipped}`, 'yellow');
    
    const successRate = this.results.total > 0 
      ? ((this.results.passed / this.results.total) * 100).toFixed(1)
      : 0;
    
    this.log(`📈 Success Rate: ${successRate}%`, successRate >= 90 ? 'green' : 'yellow');
    
    if (this.results.failed === 0) {
      this.log('\n🎉 ALL TESTS PASSED! System is healthy.', 'green');
    } else {
      this.log(`\n⚠️  ${this.results.failed} test(s) failed. Please investigate.`, 'red');
    }

    // Exit with appropriate code
    process.exit(this.results.failed > 0 ? 1 : 0);
  }

  printUsage() {
    this.logHeader('🧾 REGRESSION TEST RUNNER');
    
    this.log('Usage: node scripts/regression-test-runner.js <suite>', 'yellow');
    this.log('\nAvailable test suites:', 'white');
    
    Object.entries(testSuites).forEach(([key, suite]) => {
      this.log(`\n  ${key.padEnd(8)} - ${suite.name}`, 'cyan');
      this.log(`            ${suite.description}`, 'white');
      this.log(`            Tests: ${Array.isArray(suite.tests) ? suite.tests.length : 'all'}`, 'yellow');
      this.log(`            Timeout: ${suite.timeout}`, 'yellow');
    });

    this.log('\nExamples:', 'white');
    this.log('  node scripts/regression-test-runner.js commit   # Quick checks', 'green');
    this.log('  node scripts/regression-test-runner.js daily    # Full regression', 'green');
    this.log('  node scripts/regression-test-runner.js weekly   # Deep validation', 'green');
    this.log('  node scripts/regression-test-runner.js all      # Complete suite', 'green');
  }
}

// Main execution
async function main() {
  const runner = new RegressionTestRunner();
  const suiteName = process.argv[2];

  if (!suiteName || suiteName === '--help' || suiteName === '-h') {
    runner.printUsage();
    return;
  }

  // Verify we're in the right directory
  if (!fs.existsSync('package.json')) {
    runner.log('❌ Error: Must be run from the project root directory', 'red');
    process.exit(1);
  }

  // Verify Jest is available
  try {
    execSync('npm list jest', { stdio: 'ignore' });
  } catch (error) {
    runner.log('❌ Error: Jest is not installed. Run: npm install', 'red');
    process.exit(1);
  }

  await runner.runTestSuite(suiteName);
}

// Handle uncaught errors gracefully
process.on('uncaughtException', (error) => {
  console.error(`${colors.red}❌ Uncaught Exception: ${error.message}${colors.reset}`);
  process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
  console.error(`${colors.red}❌ Unhandled Rejection at:${colors.reset}`, promise, `${colors.red}reason:${colors.reset}`, reason);
  process.exit(1);
});

// Run the main function
main().catch(error => {
  console.error(`${colors.red}❌ Fatal Error: ${error.message}${colors.reset}`);
  process.exit(1);
});