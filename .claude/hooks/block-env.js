// PreToolUse: refuse edits to real env files (.env, .env.local, ...). .env.example stays editable.
const path = require('path');
let input = '';
process.stdin.on('data', d => (input += d)).on('end', () => {
  const file = JSON.parse(input).tool_input?.file_path || '';
  const name = path.basename(file);
  if (/^\.env(\..+)?$/.test(name) && name !== '.env.example') {
    console.error(`Blocked: ${name} holds real secrets. Edit .env.example instead, or change .env by hand.`);
    process.exit(2);
  }
});
