// Finding the skill folders (the folders that hold a SKILL.md) in an extracted repository.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { MAX_SKILL_FOLDERS, findSkillFolders, resolveFolder } from '../src/skills.ts';

const made: string[] = [];
after(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function repo(files: string[], dirs: string[] = []): string {
  const root = mkdtempSync(join(tmpdir(), 'skill-scan-skills-'));
  made.push(root);
  for (const f of files) {
    mkdirSync(dirname(join(root, f)), { recursive: true });
    writeFileSync(join(root, f), 'x');
  }
  for (const d of dirs) mkdirSync(join(root, d), { recursive: true });
  return root;
}

test('a SKILL.md at the root makes the root the one skill folder, and nothing below it is listed separately', () => {
  const root = repo(['SKILL.md', 'extras/SKILL.md', 'a/b/SKILL.md']);
  assert.deepEqual(findSkillFolders(root), { folders: [''], truncated: false });
});

test('skill folders are listed in a fixed order, and a skill folder inside another is part of the outer one', () => {
  const root = repo(['skills/b/SKILL.md', 'skills/a/SKILL.md', 'skills/a/nested/SKILL.md', 'z/SKILL.md', 'README.md']);
  assert.deepEqual(findSkillFolders(root).folders, ['skills/a', 'skills/b', 'z']);
});

test('the file name is matched without regard to case, as the scanner does; a directory called SKILL.md is not a skill', () => {
  const root = repo(['one/skill.md', 'two/Skill.MD'], ['three/SKILL.md']);
  assert.deepEqual(findSkillFolders(root).folders, ['one', 'two']);
});

test('vendored directories are not searched', () => {
  const root = repo(['node_modules/pkg/SKILL.md', 'vendor/x/SKILL.md', '.venv/y/SKILL.md', 'real/SKILL.md']);
  assert.deepEqual(findSkillFolders(root).folders, ['real']);
});

test('no skill folder is an empty list', () => {
  assert.deepEqual(findSkillFolders(repo(['README.md', 'src/a.js'])), { folders: [], truncated: false });
});

test('the search stops one past the limit, so a caller can tell "more than the limit" without listing a thousand', () => {
  const root = repo(Array.from({ length: 12 }, (_, i) => `s${String(i).padStart(2, '0')}/SKILL.md`));
  assert.equal(findSkillFolders(root, { maxFolders: 3 }).folders.length, 4);
  assert.equal(MAX_SKILL_FOLDERS, 10);
});

test('a search that reaches its directory cap or depth cap says it was cut short', () => {
  const wide = repo(Array.from({ length: 30 }, (_, i) => `d${i}/f.txt`));
  assert.equal(findSkillFolders(wide, { maxDirs: 10 }).truncated, true);
  const deep = repo([`${Array.from({ length: 8 }, (_, i) => `l${i}`).join('/')}/SKILL.md`]);
  assert.deepEqual(findSkillFolders(deep, { maxDepth: 3 }), { folders: [], truncated: true });
  assert.deepEqual(findSkillFolders(deep).folders, [Array.from({ length: 8 }, (_, i) => `l${i}`).join('/')]);
});

test('resolveFolder: a folder inside the repository, or nothing', () => {
  const root = repo(['skills/x/SKILL.md', 'file.md']);
  assert.equal(resolveFolder(root, []), root);
  assert.equal(resolveFolder(root, ['skills', 'x']), join(root, 'skills', 'x'));
  assert.equal(resolveFolder(root, ['skills', 'missing']), undefined);
  assert.equal(resolveFolder(root, ['file.md']), undefined, 'a file is not a folder');
  for (const bad of [['..'], ['skills', '..', '..'], ['.'], ['a/b'], ['']]) assert.equal(resolveFolder(root, bad), undefined, JSON.stringify(bad));
});
