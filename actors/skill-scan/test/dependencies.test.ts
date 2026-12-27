// The Actor's dependency tree carries overrides (package.json) and accepted advisories
// (osv-scanner.toml). Nothing else here runs cheerio, so a domutils, css-what or parse5 override
// that breaks it under apify would pass every other test: these run it, through the same resolution
// @crawlee/utils uses. They do not exercise the minimatch or basic-ftp overrides.
// The last test holds the reason the domutils advisories are accepted: the Actor parses no HTML.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const fromApify = createRequire(createRequire(import.meta.url).resolve('apify'));
const fromCrawleeUtils = createRequire(fromApify.resolve('@crawlee/utils'));
const cheerio = fromCrawleeUtils('cheerio');

const HTML = `<!doctype html><html><body>
  <div id="main" class="a b" data-kind="Skill Scan">
    <ul><li>one</li><li class="on">two</li><li>three</li></ul>
    <p>Fish &amp; chips \u{1F600}</p>
    <a href="https://example.com/x.pdf">doc</a>
  </div>
</body></html>`;

test('cheerio selects with the combinators, attributes and pseudo-classes css-select and css-what parse', () => {
  const $ = cheerio.load(HTML);
  const texts = (selector: string) => $(selector).toArray().map((el: unknown) => $(el).text());
  assert.deepEqual(texts('li'), ['one', 'two', 'three']);
  assert.deepEqual(texts('#main.a.b > ul li.on'), ['two']);
  assert.deepEqual(texts('li.on + li'), ['three']);
  assert.deepEqual(texts('li.on ~ li'), ['three']);
  assert.deepEqual(texts('li:not(.on)'), ['one', 'three']);
  assert.deepEqual(texts('li:nth-child(2), li:last-child'), ['two', 'three']);
  assert.deepEqual(texts('li:first'), ['one']);
  assert.deepEqual(texts('li:contains("thr")'), ['three']);
  assert.deepEqual(texts('a[href$=".pdf"][href^="https:"]'), ['doc']);
  assert.equal($('[data-kind="skill scan" i]').length, 1);
  assert.equal($('ul:has(> li.on)').length, 1);
  assert.equal($('li.on').closest('div').attr('id'), 'main');
  assert.equal($('ul').find('li').length, 3);
});

test('cheerio parses and writes HTML with the overridden parse5', () => {
  const $ = cheerio.load(HTML);
  assert.equal($('p').text(), 'Fish & chips \u{1F600}');
  assert.equal($('p').prop('outerHTML') ?? $.html($('p')), '<p>Fish &amp; chips \u{1F600}</p>');
  $('ul').append('<li>four</li>');
  assert.equal($('li').length, 4);
});

test("crawlee's htmlToText still works", () => {
  const { htmlToText } = fromApify('@crawlee/utils');
  assert.equal(htmlToText('<div><p>one</p><p>two</p><script>no()</script></div>'), 'one\ntwo');
});

test("the Actor's source imports no HTML parser and none of crawlee's HTML helpers", () => {
  const src = fileURLToPath(new URL('../src', import.meta.url));
  const files = readdirSync(src, { recursive: true, encoding: 'utf8' }).filter((f) => /\.[cm]?[jt]s$/.test(f));
  assert.ok(files.length > 0);
  for (const file of files) {
    const code = readFileSync(join(src, file), 'utf8');
    assert.doesNotMatch(code, /['"`](?:@crawlee\/|crawlee|cheerio|htmlparser2|domutils|css-select|parse5)/, file);
  }
});
