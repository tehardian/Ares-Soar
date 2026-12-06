// PostToolUse: format edited .rs files. Silently does nothing until rustfmt is installed.
const { spawnSync } = require('child_process');
let input = '';
process.stdin.on('data', d => (input += d)).on('end', () => {
  const file = JSON.parse(input).tool_input?.file_path || '';
  if (!file.endsWith('.rs')) return;
  // shortcut: edition hardcoded to 2021, switch to `cargo fmt` once backend/Cargo.toml exists if edition changes
  const r = spawnSync('rustfmt', ['--edition', '2021', file], { encoding: 'utf8' });
  if (r.error) return; // rustfmt not installed
  if (r.status !== 0) {
    console.error(`rustfmt failed on ${file}:\n${r.stderr}`);
    process.exit(2); // shows the parse error to Claude so it fixes the file
  }
});
