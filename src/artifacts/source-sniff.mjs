// Source files that act as agent artifacts without a telltale path: MCP servers (their tool
// descriptions are prompts) and Python that loads a model or cache it downloads. They are found by
// reading the file, so only plausible candidates are read, and tests and fixtures are skipped.

import { loadsDownloadedCode } from '../detect/signals/downloaded-loads.mjs';
import { isMcpServerSource } from '../detect/signals/mcp-server-source.mjs';

export const MAX_SNIFF_BYTES = 256 * 1024;
export const MAX_SNIFFED_FILES = 20000;

const SNIFF_EXT_RE = /\.(?:py|[cm]?[jt]s)$/i;
const NOT_SOURCE_RE = /\.d\.[cm]?ts$|\.min\.[cm]?js$/i;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|testing|spec|specs|fixtures?|__fixtures__|__mocks__|e2e|testdata|test_data)\/|(?:^|\/)(?:test_[^/]*\.py|[^/]*_tests?\.py|conftest\.py|[^/]*\.(?:test|spec)\.[cm]?[jt]s)$/i;

export function isSniffCandidate(rel) {
  const r = String(rel ?? '');
  return SNIFF_EXT_RE.test(r) && !NOT_SOURCE_RE.test(r) && !TEST_PATH_RE.test(r);
}

/** 'auto' when the file is an MCP server or loads something it downloads, else null. */
export function sniffedKind(rel, content) {
  const text = String(content ?? '');
  if (!text) return null;
  if (isMcpServerSource(rel, text)) return 'auto';
  if (/\.py$/i.test(rel) && loadsDownloadedCode(text)) return 'auto';
  return null;
}
