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
    '^@/app/(.*)$': '<rootDir>/src/app/$1',
    '^uuid$': require.resolve('uuid')
  },
  transform: {
    '^.+\\.(ts|tsx)$': ['@swc/jest', {
      jsc: {
        parser: {
          syntax: 'typescript',
          tsx: true,
        },
        target: 'es2020',
      },
    }],
  },
  transformIgnorePatterns: [
    'node_modules/(?!(uuid)/)'
  ]
}

module.exports = createJestConfig(customJestConfig)