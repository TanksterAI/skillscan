// Which files play which role: prose the agent reads, scripts that run, manifests. Shared by the walker and the checks.
export const MARKDOWN_EXTS = new Set(['.md', '.markdown', '.mdx', '.txt']);
export const SCRIPT_EXTS = new Set(['.sh', '.bash', '.zsh', '.ksh', '.fish', '.ps1', '.psm1', '.bat', '.cmd', '.py', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.rb', '.pl', '.php', '.lua', '.vbs', '.wsf', '.js2']);
// Other text formats an agent may read as instructions. They get the prompt-injection check (not the script rules).
export const PROSE_EXTS = new Set([...MARKDOWN_EXTS, '.rst', '.adoc', '.yaml', '.yml', '.toml', '.json', '.ini', '.cfg', '.conf']);
export const EXEC_EXTS = new Set(['.exe', '.dll', '.scr', '.msi', '.jar', '.bat', '.cmd', '.ps1']);

/** True when the file name or first bytes say this is text that a check reads (so a NUL byte there is suspicious, not normal). */
export function hasTextRole(name, ext, head) {
  if (name.toLowerCase() === 'skill.md') return true;
  if (PROSE_EXTS.has(ext) || SCRIPT_EXTS.has(ext)) return true;
  return head.length >= 2 && head[0] === 0x23 && head[1] === 0x21; // "#!"
}
/** Text that at least one content check reads: prose, scripts, extensionless files, shebang scripts. */
export function isPatternScanned(name, ext, text) {
  return PROSE_EXTS.has(ext) || SCRIPT_EXTS.has(ext) || ext === '' || text.startsWith('#!') || name.toLowerCase() === 'skill.md';
}
