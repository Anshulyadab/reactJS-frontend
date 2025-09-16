const nextJest = require('next/jest')

const createJestConfig = nextJest({
  dir: './',
})

const customJestConfig = {
  setupFilesAfterEnv: ['<rootDir>/jest.setup.js'],
  testEnvironment: 'node',
  setupFiles: ['<rootDir>/jest.env.js'],
  moduleNameMapper: {
    '^@/(.*)$': '<rootDir>/src/$1',
    '^@/lib/(.*)$': '<rootDir>/lib/$1',
    '^@/middleware/(.*)$': '<rootDir>/src/middleware/$1',
    '^@/app/(.*)$': '<rootDir>/src/app/$1'
  },
  transformIgnorePatterns: [
    'node_modules/(?!(uuid)/)'
  ]
}

module.exports = createJestConfig(customJestConfig)