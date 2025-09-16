// Mock for uuid module to handle ES module issues in Jest
let counter = 0;

module.exports = {
  v4: () => `mocked-uuid-v4-${++counter}`,
  v1: () => `mocked-uuid-v1-${++counter}`,
  v3: () => `mocked-uuid-v3-${++counter}`,
  v5: () => `mocked-uuid-v5-${++counter}`,
  NIL: '00000000-0000-0000-0000-000000000000',
  version: () => 4,
  validate: () => true,
  stringify: () => 'mocked-uuid-string',
  parse: () => Buffer.alloc(16)
};