import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  clampLimit,
  decodeMimeWords,
  decodeTransferEncoding,
  evaluateSenderWake,
  extractEmailAddress,
  findMessage,
  isSafeContactName,
  isSafeMaildirUser,
  isSafeMessageId,
  listBox,
  listUsers,
  parseMessage,
  sanitizeFilename,
  sanitizeHeaderValue,
  sanitizeLogLine,
  splitHeaderBody,
  type Contact,
} from '../mail.js';

// ── Header / CRLF / log sanitization ──

test('sanitizeHeaderValue and sanitizeLogLine strip CRLF and control characters', () => {
  assert.equal(sanitizeHeaderValue('Hello\r\nBcc: evil@x\t\x00world\x1b'), 'Hello Bcc: evil@x world');
  assert.equal(sanitizeLogLine('line1\r\nline2\nline3\x00'), 'line1 line2 line3');
});

test('splitHeaderBody splits on the earliest blank line even when LF headers have CRLF in body', () => {
  const raw = 'From: real@example.org\nSubject: ok\n\nFrom: fake@evil.com\r\n\r\nBody text';
  const { head, body } = splitHeaderBody(raw);
  assert.equal(head, 'From: real@example.org\nSubject: ok');
  assert.equal(body, 'From: fake@evil.com\r\n\r\nBody text');
});

test('parseMessage keeps the first From header and sanitizes injected MIME-word CRLFs', () => {
  // Base64 of "Hello\r\nFake-Header: boom"
  const b64 = Buffer.from('Hello\r\nFake-Header: boom', 'utf8').toString('base64');
  const raw = Buffer.from(
    [
      'From: real@example.org',
      'From: spoofed@trusted.org',
      `Subject: =?UTF-8?B?${b64}?=`,
      '',
      'Body content here.',
    ].join('\r\n'),
    'utf8',
  );
  const parsed = parseMessage(raw);
  assert.equal(parsed.headers.from, 'real@example.org');
  assert.equal(parsed.headers.subject, 'Hello Fake-Header: boom');
  assert.doesNotMatch(parsed.headers.subject, /[\r\n]/);
  assert.equal(parsed.body, 'Body content here.');
});

test('decodeMimeWords decodes adjacent B/Q encoded words and UTF-8 bytes', () => {
  const utf8B = Buffer.from('Café — ', 'utf8').toString('base64');
  const header = `=?UTF-8?B?${utf8B}?=   =?UTF-8?Q?r=C3=A9sum=C3=A9?=`;
  assert.equal(decodeMimeWords(header), 'Café — résumé');
});

test('decodeTransferEncoding preserves multi-byte UTF-8 in quoted-printable and respects latin1', () => {
  const qpUtf8 = decodeTransferEncoding(
    'Hello =E2=80=94 caf=C3=A9=\r\n world',
    'Content-Type: text/plain; charset="utf-8"\r\nContent-Transfer-Encoding: quoted-printable',
  );
  assert.equal(qpUtf8, 'Hello — café world');

  const qpLatin1 = decodeTransferEncoding(
    'caf=E9',
    'Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable',
  );
  assert.equal(qpLatin1, 'café');

  const b64 = decodeTransferEncoding(
    Buffer.from('Base64 — UTF-8!', 'utf8').toString('base64'),
    'Content-Transfer-Encoding: base64',
  );
  assert.equal(b64, 'Base64 — UTF-8!');
});

// ── Multipart & attachment filename safety ──

test('parseMessage extracts text/plain from nested multipart/mixed -> multipart/alternative and sanitizes attachment filenames', () => {
  const raw = Buffer.from(
    [
      'From: Alice <alice@example.org>',
      'Subject: Nested test',
      'Content-Type: multipart/mixed; boundary="outer"',
      '',
      '--outer',
      'Content-Type: multipart/alternative; boundary="inner"',
      '',
      '--inner',
      'Content-Type: text/plain; charset="utf-8"',
      'Content-Transfer-Encoding: quoted-printable',
      '',
      'Nested =E2=80=94 plain text.',
      '--inner',
      'Content-Type: text/html; charset="utf-8"',
      '',
      '<p>HTML ignored</p>',
      '--inner--',
      '--outer',
      'Content-Type: application/pdf; name="../../../../etc/passwd"',
      'Content-Disposition: attachment; filename="..\\..\\Windows\\report.pdf"',
      '',
      'PDFBYTES',
      '--outer',
      'Content-Type: application/octet-stream',
      'Content-Disposition: attachment; filename=".."',
      '',
      'DOTS',
      '--outer--',
    ].join('\r\n'),
    'utf8',
  );

  const parsed = parseMessage(raw);
  assert.equal(parsed.body, 'Nested — plain text.');
  assert.equal(parsed.attachments.length, 2);
  assert.equal(parsed.attachments[0].filename, 'report.pdf');
  assert.equal(parsed.attachments[1].filename, 'unnamed');
});

test('sanitizeFilename strips traversal, backslashes, leading dots, and control chars', () => {
  assert.equal(sanitizeFilename('../../../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\evil\\payload.txt'), 'payload.txt');
  assert.equal(sanitizeFilename('.hidden.txt'), 'hidden.txt');
  assert.equal(sanitizeFilename('..'), 'unnamed');
  assert.equal(sanitizeFilename('.'), 'unnamed');
  assert.equal(sanitizeFilename('safe\r\nname.pdf'), 'safe name.pdf');
});

// ── Address extraction & wake-gating security ──

test('extractEmailAddress defeats display-name and comment spoofing and fails closed on multi-address', () => {
  assert.equal(extractEmailAddress('Alice Smith <Alice@Example.ORG>'), 'alice@example.org');
  assert.equal(
    extractEmailAddress('"Alice <alice@example.org>" <attacker@evil.com>'),
    'attacker@evil.com',
  );
  assert.equal(
    extractEmailAddress('(alice@example.org) attacker@evil.com'),
    'attacker@evil.com',
  );
  assert.equal(extractEmailAddress('alice@example.org (Alice)'), 'alice@example.org');
  // Multiple addresses or multiple angle brackets: fail closed
  assert.equal(extractEmailAddress('alice@example.org, evil@attacker.com'), '');
  assert.equal(extractEmailAddress('<alice@example.org> <evil@attacker.com>'), '');
  assert.equal(extractEmailAddress(''), '');
  assert.equal(extractEmailAddress('not-an-email'), '');
});

test('evaluateSenderWake never wakes on empty From against a contact without email', () => {
  const contacts: Record<string, Contact> = {
    discordOnlyFriend: {
      wake: true,
      channels: { discord: 'discord:12345' }, // no email field!
    },
    alice: {
      wake: true,
      channels: { email: 'Alice@Example.ORG' },
    },
    bob: {
      wake: false,
      channels: { email: 'bob@example.org' },
    },
  };

  // Regression: empty From must NEVER match a contact with missing email!
  assert.deepEqual(evaluateSenderWake('', contacts), { wake: false });
  assert.deepEqual(evaluateSenderWake('   ', contacts), { wake: false });

  // Spoofed display name must NOT wake as alice
  assert.deepEqual(
    evaluateSenderWake('"Alice <alice@example.org>" <evil@spam.test>', contacts),
    { wake: false },
  );

  // Real alice wakes
  assert.deepEqual(evaluateSenderWake('Alice <alice@example.org>', contacts), {
    wake: true,
    who: 'alice',
  });

  // Real bob does not wake
  assert.deepEqual(evaluateSenderWake('bob@example.org', contacts), {
    wake: false,
    who: 'bob',
  });
});

// ── Maildir path safety & validation helpers ──

test('Maildir helpers block traversal, dotfiles, directories, and symlinks', () => {
  const root = mkdtempSync(join(tmpdir(), 'mail-mcpl-test-'));
  const outside = mkdtempSync(join(tmpdir(), 'mail-mcpl-outside-'));
  try {
    mkdirSync(join(root, 'alice', 'new'), { recursive: true });
    mkdirSync(join(root, 'alice', 'cur'), { recursive: true });
    mkdirSync(join(root, '.hidden', 'new'), { recursive: true });
    mkdirSync(join(outside, 'extuser', 'new'), { recursive: true });
    symlinkSync(join(outside, 'extuser'), join(root, 'linkeduser'));

    writeFileSync(join(root, 'alice', 'new', '1001.msg.eml'), 'From: a@b\n\nhi');
    writeFileSync(join(root, 'alice', 'new', '.dotfile'), 'secret');
    mkdirSync(join(root, 'alice', 'new', 'subdir'));
    writeFileSync(join(outside, 'secret.txt'), 'top secret');
    symlinkSync(join(outside, 'secret.txt'), join(root, 'alice', 'new', 'symlink.eml'));

    assert.deepEqual(listUsers(root), ['alice']);
    assert.deepEqual(listBox(root, 'alice', 'new'), ['1001.msg.eml']);
    assert.deepEqual(listBox(root, '../etc', 'new'), []);
    assert.deepEqual(listBox(root, '.hidden', 'new'), []);

    // Valid message lookup works
    const found = findMessage(root, '1001.msg.eml');
    assert.ok(found);
    assert.equal(found.user, 'alice');
    assert.equal(found.box, 'new');

    // Traversal, dotfiles, directories, and symlinks are ALL rejected
    for (const badId of [
      '',
      '.',
      '..',
      '.dotfile',
      'subdir',
      'symlink.eml',
      '../new/1001.msg.eml',
      'alice/new/1001.msg.eml',
      '..\\alice\\new\\1001.msg.eml',
      '1001.msg.eml\x00',
    ]) {
      assert.equal(findMessage(root, badId), null, `expected null for id=${JSON.stringify(badId)}`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('isSafeMaildirUser, isSafeMessageId, isSafeContactName, and clampLimit validate inputs', () => {
  assert.equal(isSafeMaildirUser('alice'), true);
  assert.equal(isSafeMaildirUser('../bob'), false);
  assert.equal(isSafeMaildirUser('.hidden'), false);

  assert.equal(isSafeMessageId('12345.eml'), true);
  assert.equal(isSafeMessageId('..'), false);
  assert.equal(isSafeMessageId('a/b'), false);

  assert.equal(isSafeContactName('alice'), true);
  assert.equal(isSafeContactName('__proto__'), false);
  assert.equal(isSafeContactName('constructor'), false);
  assert.equal(isSafeContactName('prototype'), false);
  assert.equal(isSafeContactName(''), false);
  assert.equal(isSafeContactName('bad\nname'), false);

  assert.equal(clampLimit(undefined), 20);
  assert.equal(clampLimit('not-a-number'), 20);
  assert.equal(clampLimit(Number.NaN), 20);
  assert.equal(clampLimit(Number.POSITIVE_INFINITY), 20);
  assert.equal(clampLimit(-10), 1);
  assert.equal(clampLimit(500), 100);
  assert.equal(clampLimit(15.9), 15);
});
