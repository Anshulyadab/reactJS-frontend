// Mock for uuid module to handle ES module issues in Jest
module.exports = {
  v4: () => 'mocked-uuid-v4',
  v1: () => 'mocked-uuid-v1',
  v3: () => 'mocked-uuid-v3',
  v5: () => 'mocked-uuid-v5',
  NIL: '00000000-0000-0000-0000-000000000000',
  version: () => 4,
  validate: () => true,
  stringify: () => 'mocked-uuid-string',
  parse: () => new Array(16).fill(0)
};