// Mock Next.js response and headers
global.Response = class {
  constructor(body, init) {
    return new globalThis.Response(body, init)
  }
}

global.Headers = class {
  constructor(init) {
    return new globalThis.Headers(init)
  }
}

// Mock process.env
process.env.JWT_SECRET = 'test-secret'
process.env.REFRESH_TOKEN_SECRET = 'test-refresh-secret'

// Extend Jest timeout for async operations
jest.setTimeout(10000)