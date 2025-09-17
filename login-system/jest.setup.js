// Mock Next.js response and headers
const OriginalResponse = globalThis.Response;

global.Response = class extends OriginalResponse {
  static json(data, init) {
    return new OriginalResponse(JSON.stringify(data), {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...init?.headers
      }
    })
  }
}

global.Headers = class {
  constructor(init) {
    return new globalThis.Headers(init)
  }
}

// Set environment variables for testing
process.env.NODE_ENV = 'test';
process.env.ACCESS_SECRET = 'test_access_token_secret_key_here';
process.env.REFRESH_SECRET = 'test_refresh_token_secret_key_here';
process.env.DATABASE_URL = 'file:./prisma/test.db';

// Import Prisma Client for database cleanup
const { PrismaClient } = require('./node_modules/.prisma/client-test');
const prisma = new PrismaClient();

// Clean up database before all tests (not before each test)
beforeAll(async () => {
  // Delete all data in reverse order of dependencies
  await prisma.auditLog.deleteMany();
  await prisma.backupCode.deleteMany();
  await prisma.session.deleteMany();
  await prisma.refreshToken.deleteMany();
  await prisma.passwordHistory.deleteMany();
  await prisma.profile.deleteMany();
  await prisma.user.deleteMany();
});

// Disconnect from database after all tests
afterAll(async () => {
  await prisma.$disconnect();
});

// Extend Jest timeout for async operations
jest.setTimeout(10000)