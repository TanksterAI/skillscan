// Finding the skill folders in an extracted repository: the folders that hold a SKILL.md. A skill
// folder that sits inside another is part of the outer one (the scanner reads the whole folder), so
// the search does not go below a skill folder. The file name is matched without regard to case, as
// the scanner does (it treats `skill.md` as a skill file too). Vendored directories are not
// searched, as the scanner does not scan them.
import { lstatSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/** The most skill folders one scan covers. A repository with more is refused, with a pointer to /tree/ URLs. */
export const MAX_SKILL_FOLDERS = 10;

const VENDORED = new Set(['node_modules', 'vendor', '.venv', 'venv', '__pycache__', 'site-packages']);
const byCodeUnit = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export interface FoundSkills {
  /** POSIX paths relative to the searched root, `''` for the root itself, in a fixed order. */
  folders: string[];
  /** The search stopped at its directory or depth cap, so there may be more. */
  truncated: boolean;
}

/** At most `maxFolders + 1` folders are returned: one past the limit says "more than the limit". */
export function findSkillFolders(root: string, options: { maxFolders?: number; maxDirs?: number; maxDepth?: number } = {}): FoundSkills {
  const maxFolders = options.maxFolders ?? MAX_SKILL_FOLDERS;
  const maxDirs = options.maxDirs ?? 5000;
  const maxDepth = options.maxDepth ?? 12;
  const folders: string[] = [];
  let truncated = false;
  let visited = 0;
  let level: Array<{ abs: string; rel: string }> = [{ abs: root, rel: '' }];
  for (let depth = 0; level.length > 0; depth++) {
    const next: Array<{ abs: string; rel: string }> = [];
    for (const dir of level.sort((a, b) => byCodeUnit(a.rel, b.rel))) {
      if (++visited > maxDirs) {
        truncated = true;
        return { folders: folders.sort(byCodeUnit), truncated };
      }
      let names: string[];
      try {
        names = readdirSync(dir.abs).sort(byCodeUnit);
      } catch {
        continue;
      }
      let isSkill = false;
      const subdirs: string[] = [];
      for (const name of names) {
        let st;
        try {
          st = lstatSync(join(dir.abs, name));
        } catch {
          continue;
        }
        if (st.isFile() && name.toLowerCase() === 'skill.md') isSkill = true;
        else if (st.isDirectory() && !VENDORED.has(name)) subdirs.push(name);
      }
      if (isSkill) {
        folders.push(dir.rel);
        if (folders.length > maxFolders) return { folders: folders.sort(byCodeUnit), truncated };
        continue;
      }
      if (subdirs.length > 0 && depth >= maxDepth) {
        truncated = true;
        continue;
      }
      for (const name of subdirs) next.push({ abs: join(dir.abs, name), rel: dir.rel === '' ? name : `${dir.rel}/${name}` });
    }
    level = next;
  }
  return { folders: folders.sort(byCodeUnit), truncated };
}

/** The folder a /tree/ URL names, inside the extracted repository, or undefined when it is not a directory there. */
export function resolveFolder(root: string, parts: readonly string[]): string | undefined {
  let current = root;
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..' || part.includes('/') || part.includes('\\')) return undefined;
    current = join(current, part);
  }
  try {
    const st = lstatSync(current);
    return st.isDirectory() ? current : undefined;
  } catch {
    return undefined;
  }
}
