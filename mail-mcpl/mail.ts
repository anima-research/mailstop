import { existsSync, lstatSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

export interface Contact {
  met?: string;
  notes?: string;
  wake?: boolean;
  channels?: Record<string, string>;
}

export interface ParsedMessage {
  headers: Record<string, string>;
  body: string;
  attachments: Array<{ filename: string; approxBytes: number }>;
}

export interface MessageLocation {
  user: string;
  box: 'new' | 'cur';
  path: string;
}

const TRACKED_HEADERS = new Set([
  'from',
  'to',
  'cc',
  'subject',
  'date',
  'message-id',
  'reply-to',
]);

const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_MIME_DEPTH = 8;

/** Collapse CR/LF/tabs and strip ASCII control characters from a header value. */
export function sanitizeHeaderValue(value: string): string {
  return value
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
}

/** Ensure log messages cannot inject additional lines or control characters. */
export function sanitizeLogLine(msg: string): string {
  return msg
    .replace(/[\r\n]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '');
}

/** Sanitize an attachment filename: decode MIME words, strip paths and control chars. */
export function sanitizeFilename(raw: string): string {
  const decoded = sanitizeHeaderValue(decodeMimeWords(raw));
  // Split on both POSIX '/' and Windows '\' separators.
  const segments = decoded.split(/[/\\]+/).filter(Boolean);
  let base = segments.length > 0 ? segments[segments.length - 1] : '';
  base = base.replace(/^\.+/, '').trim();
  if (!base || base === '.' || base === '..') return 'unnamed';
  return base;
}

/** Validate a Maildir user directory name (no traversal, hidden names, or separators). */
export function isSafeMaildirUser(user: string): boolean {
  if (!user || user === '.' || user === '..') return false;
  if (user.startsWith('.')) return false;
  if (user.includes('/') || user.includes('\\') || user.includes('..')) return false;
  if (/[\x00-\x1f\x7f\s]/.test(user)) return false;
  return true;
}

/** Validate a Maildir message filename id (strictly a single non-hidden filename). */
export function isSafeMessageId(id: string): boolean {
  if (!id || id === '.' || id === '..') return false;
  if (id.startsWith('.')) return false;
  if (id.includes('/') || id.includes('\\') || id.includes('..')) return false;
  if (/[\x00-\x1f\x7f]/.test(id)) return false;
  return true;
}

/** Reject dangerous or empty contact keys (prototype pollution / control chars). */
export function isSafeContactName(name: string): boolean {
  const trimmed = name.trim();
  if (!trimmed || RESERVED_KEYS.has(trimmed)) return false;
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return false;
  return true;
}

/** Clamp a numeric list limit safely even when given NaN / Infinity / invalid values. */
export function clampLimit(raw: unknown, fallback = 20, min = 1, max = 100): number {
  const n = Number(raw ?? fallback);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.trunc(n), min), max);
}

/**
 * Strip RFC-2822 quoted strings ("...") and comments ((...)) from a header value
 * so display-name text such as `"Alice <alice@example.org>" <evil@x>` cannot
 * spoof the extracted mailbox address.
 */
function stripQuotesAndComments(input: string): string {
  let out = '';
  let inQuotes = false;
  let escaped = false;
  let commentDepth = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') escaped = true;
      else if (ch === '"') {
        inQuotes = false;
        out += ' ';
      }
      continue;
    }
    if (commentDepth > 0) {
      if (ch === '\\') escaped = true;
      else if (ch === '(') commentDepth++;
      else if (ch === ')') {
        commentDepth--;
        if (commentDepth === 0) out += ' ';
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      continue;
    }
    if (ch === '(') {
      commentDepth = 1;
      continue;
    }
    out += ch;
  }
  return out;
}

/**
 * Extract a single normalized email address from a From header.
 * Returns '' on empty, unparseable, or multi-address headers (fail-closed).
 */
export function extractEmailAddress(fromHeader: string): string {
  const cleaned = sanitizeHeaderValue(fromHeader);
  if (!cleaned) return '';

  const stripped = stripQuotesAndComments(cleaned);
  // Multiple comma-separated addresses: fail closed so an attacker cannot sneak
  // a wake-listed address alongside another mailbox.
  if (stripped.includes(',')) return '';

  const angleMatches = [...stripped.matchAll(/<([^<>]*)>/g)];
  let candidate: string;
  if (angleMatches.length > 1) {
    return '';
  } else if (angleMatches.length === 1) {
    candidate = angleMatches[0][1].trim();
  } else {
    if (stripped.includes('<') || stripped.includes('>')) return '';
    candidate = stripped.trim();
  }

  candidate = candidate.toLowerCase();
  if (!candidate || /\s/.test(candidate)) return '';
  const at = candidate.indexOf('@');
  if (at <= 0 || at !== candidate.lastIndexOf('@') || at === candidate.length - 1) {
    return '';
  }
  return candidate;
}

/** May this email sender wake the agent? Unknown or unparseable senders never wake. */
export function evaluateSenderWake(
  fromHeader: string,
  contacts: Record<string, Contact>,
): { wake: boolean; who?: string } {
  const addr = extractEmailAddress(fromHeader);
  if (!addr) return { wake: false };

  for (const [name, c] of Object.entries(contacts)) {
    const contactEmail = extractEmailAddress(c?.channels?.email ?? '');
    if (contactEmail && contactEmail === addr) {
      return { wake: c.wake === true, who: name };
    }
  }
  return { wake: false };
}

/** Split an RFC-2822 message or MIME part into header and body at the earliest blank line. */
export function splitHeaderBody(text: string): { head: string; body: string } {
  if (text.startsWith('\r\n')) return { head: '', body: text.slice(2) };
  if (text.startsWith('\n')) return { head: '', body: text.slice(1) };

  const crlfIdx = text.indexOf('\r\n\r\n');
  const lfIdx = text.indexOf('\n\n');

  if (crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx)) {
    return { head: text.slice(0, crlfIdx), body: text.slice(crlfIdx + 4) };
  }
  if (lfIdx >= 0) {
    return { head: text.slice(0, lfIdx), body: text.slice(lfIdx + 2) };
  }
  return { head: text, body: '' };
}

/** Decode RFC-2047 encoded words in headers (=?utf-8?B?...?= / ?Q?...). */
export function decodeMimeWords(s: string): string {
  // RFC 2047 §6.2: linear whitespace between adjacent encoded-words is ignored.
  const collapsed = s.replace(/(\?=)[ \t]+(=\?)/g, '$1$2');
  const decoded = collapsed.replace(
    /=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g,
    (match, cs: string, enc: string, data: string) => {
      try {
        let buf: Buffer;
        if (/b/i.test(enc)) {
          buf = Buffer.from(data, 'base64');
        } else {
          const bytes: number[] = [];
          const qText = data.replace(/_/g, ' ');
          for (let i = 0; i < qText.length; i++) {
            if (qText[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(qText.slice(i + 1, i + 3))) {
              bytes.push(parseInt(qText.slice(i + 1, i + 3), 16));
              i += 2;
            } else {
              bytes.push(qText.charCodeAt(i) & 0xff);
            }
          }
          buf = Buffer.from(bytes);
        }
        return buf.toString(/utf-?8/i.test(cs) ? 'utf8' : 'latin1');
      } catch {
        return match;
      }
    },
  );
  return sanitizeHeaderValue(decoded);
}

/** Decode base64 or quoted-printable body content (preserving multi-byte UTF-8). */
export function decodeTransferEncoding(body: string, head: string): string {
  const unfolded = head.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n[ \t]+/g, ' ');
  const isLatin1 = /charset="?((iso-8859-1)|(latin-?1)|(windows-1252))"?/i.test(unfolded);
  const enc: BufferEncoding = isLatin1 ? 'latin1' : 'utf8';

  if (/^content-transfer-encoding:\s*base64\b/im.test(unfolded)) {
    try {
      return Buffer.from(body.replace(/\s+/g, ''), 'base64').toString(enc);
    } catch {
      return body;
    }
  }
  if (/^content-transfer-encoding:\s*quoted-printable\b/im.test(unfolded)) {
    const softUnwrapped = body.replace(/=\r?\n/g, '');
    const bytes: number[] = [];
    for (let i = 0; i < softUnwrapped.length; i++) {
      if (
        softUnwrapped[i] === '=' &&
        /^[0-9A-Fa-f]{2}$/.test(softUnwrapped.slice(i + 1, i + 3))
      ) {
        bytes.push(parseInt(softUnwrapped.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        const chunk = Buffer.from(softUnwrapped[i], 'utf8');
        for (const b of chunk) bytes.push(b);
      }
    }
    return Buffer.from(bytes).toString(enc);
  }
  return body;
}

function extractMultipartBoundary(unfoldedHead: string): string | null {
  for (const line of unfoldedHead.split('\n')) {
    if (!/^content-type:\s*multipart\//i.test(line)) continue;
    const quoted = /;\s*boundary="([^"\r\n]+)"/i.exec(line);
    if (quoted) return quoted[1];
    const bare = /;\s*boundary=([^;\s\r\n]+)/i.exec(line);
    if (bare) return bare[1];
  }
  return null;
}

function extractParts(
  unfoldedHead: string,
  rest: string,
  attachments: Array<{ filename: string; approxBytes: number }>,
  depth: number,
): string {
  if (depth > MAX_MIME_DEPTH) return '';

  const boundaryToken = extractMultipartBoundary(unfoldedHead);
  if (!boundaryToken) {
    return decodeTransferEncoding(rest, unfoldedHead);
  }

  const delimiter = `--${boundaryToken}`;
  const rawParts = rest.split(delimiter).slice(1);
  let body = '';

  for (const rawPart of rawParts) {
    if (rawPart.startsWith('--')) break; // closing boundary
    const trimmedLeading = rawPart.replace(/^\r?\n/, '');
    const { head: pHeadRaw, body: pBody } = splitHeaderBody(trimmedLeading);
    const pHead = pHeadRaw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n[ \t]+/g, ' ');

    const fname =
      /filename="([^"\r\n]+)"/i.exec(pHead) ??
      /filename=([^;\r\n]+)/i.exec(pHead);
    if (fname) {
      attachments.push({
        filename: sanitizeFilename(fname[1]),
        approxBytes: pBody.length,
      });
      continue;
    }

    if (/^content-type:\s*multipart\//im.test(pHead)) {
      const nested = extractParts(pHead, pBody, attachments, depth + 1);
      if (nested) body += (body ? '\n' : '') + nested;
      continue;
    }

    if (
      /^content-type:\s*text\/plain\b/im.test(pHead) ||
      (!/^content-type:/im.test(pHead) && !body)
    ) {
      body += decodeTransferEncoding(pBody, pHead);
    }
  }

  return body;
}

/** Minimal RFC-2822 header parse + text-body extraction. Returns decoded
 *  headers of interest, the text/plain part (best effort), and attachment
 *  metadata. Never returns attachment content. */
export function parseMessage(raw: Buffer): ParsedMessage {
  const text = raw.toString('utf8');
  const { head, body: rest } = splitHeaderBody(text);
  const unfoldedHead = head
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n[ \t]+/g, ' ');

  const headers: Record<string, string> = {};
  for (const line of unfoldedHead.split('\n')) {
    const i = line.indexOf(':');
    if (i > 0) {
      const k = line.slice(0, i).trim().toLowerCase();
      // Keep the first occurrence of tracked headers to prevent duplicate-header spoofing.
      if (TRACKED_HEADERS.has(k) && !(k in headers)) {
        headers[k] = decodeMimeWords(line.slice(i + 1).trim());
      }
    }
  }

  const attachments: Array<{ filename: string; approxBytes: number }> = [];
  const isMultipart = extractMultipartBoundary(unfoldedHead) !== null;
  let body = extractParts(unfoldedHead, rest, attachments, 0);
  if (isMultipart && !body.trim()) {
    body = '(no text/plain part; see attachments/parts list)';
  }
  return { headers, body: body.trim(), attachments };
}

// ---------------------------------------------------------------------------
// Maildir access (read-only traversal + safe message lookup)
// ---------------------------------------------------------------------------

export function listUsers(root: string): string[] {
  if (!existsSync(root)) return [];
  return readdirSync(root, { withFileTypes: true })
    .filter((d) => {
      if (!d.isDirectory() || d.isSymbolicLink() || !isSafeMaildirUser(d.name)) return false;
      const newPath = join(root, d.name, 'new');
      try {
        return lstatSync(newPath).isDirectory();
      } catch {
        return false;
      }
    })
    .map((d) => d.name)
    .sort();
}

export function listBox(root: string, user: string, box: 'new' | 'cur'): string[] {
  if (!isSafeMaildirUser(user)) return [];
  const dir = join(root, user, box);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((d) => d.isFile() && !d.isSymbolicLink() && isSafeMessageId(d.name))
    .map((d) => d.name)
    .sort();
}

export function findMessage(root: string, id: string): MessageLocation | null {
  if (!isSafeMessageId(id)) return null;
  const resolvedRoot = resolve(root);
  for (const user of listUsers(root)) {
    for (const box of ['new', 'cur'] as const) {
      const p = join(root, user, box, id);
      const resolvedPath = resolve(p);
      if (!resolvedPath.startsWith(resolvedRoot + '/') && resolvedPath !== resolvedRoot) {
        continue;
      }
      try {
        if (lstatSync(p).isFile()) {
          return { user, box, path: p };
        }
      } catch {
        // missing or inaccessible
      }
    }
  }
  return null;
}
