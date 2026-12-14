// Where a package install or a download points: the public registry, this machine or a
// private network, a hosted private-registry service, or somewhere else.

const LOCAL_HOST_RE =
  /^(?:localhost|[\w.-]+\.localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|host\.docker\.internal|[\w.-]+\.(?:local|internal|lan|corp|intranet|home\.arpa))$/i;

const PUBLIC_REGISTRIES = new Set([
  'registry.npmjs.org',
  'registry.npmjs.com',
  'registry.yarnpkg.com',
  'pypi.org',
  'pypi.python.org',
  'files.pythonhosted.org',
  'crates.io',
  'index.crates.io',
  'static.crates.io',
  'repo.maven.apache.org',
  'repo1.maven.org',
  'central.sonatype.com',
  'api.nuget.org',
  'rubygems.org',
  'proxy.golang.org',
]);

// Package indexes a project publishes its own wheels on, and the long-standing public mirrors of
// npm and PyPI: pointing an install at one of these is ordinary.
const VENDOR_AND_MIRROR_HOSTS = new Set([
  'download.pytorch.org',
  'test.pypi.org',
  'test-files.pythonhosted.org',
  'pypi.anaconda.org',
  'pypi.nvidia.com',
  'pypi.ngc.nvidia.com',
  'data.pyg.org',
  'registry.npmmirror.com',
  'registry.npm.taobao.org',
  'mirrors.aliyun.com',
  'mirrors.cloud.tencent.com',
  'mirrors.tencent.com',
  'repo.huaweicloud.com',
  'mirrors.huaweicloud.com',
  'pypi.tuna.tsinghua.edu.cn',
  'mirrors.tuna.tsinghua.edu.cn',
  'mirrors.bfsu.edu.cn',
  'mirrors.ustc.edu.cn',
  'pypi.mirrors.ustc.edu.cn',
  'mirror.baidu.com',
  'pypi.douban.com',
  'mirror.sjtu.edu.cn',
  'mirrors.sjtug.sjtu.edu.cn',
  'mirror.nju.edu.cn',
]);

// Hosted services organisations run their private registries on. Anyone can open an account on
// most of them, so an address here is not proof the registry is the organisation's own.
const REGISTRY_SERVICE_RE =
  /(?:^|\.)(?:jfrog\.io|artifactoryonline\.com|pkgs\.dev\.azure\.com|pkgs\.visualstudio\.com|pkg\.github\.com|cloudsmith\.io|fury\.io|gemfury\.com|pkg\.dev|packagecloud\.io|sonatype\.app|myget\.org)$|\.codeartifact\.[\w-]+\.amazonaws\.com$|^gitlab\.com$/i;

export function hostOf(url) {
  let u;
  try {
    u = new URL(String(url ?? '').trim());
  } catch {
    return null;
  }
  if (!/^(?:https?|wss?):$/.test(u.protocol)) return null;
  return u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '') || null;
}

export function isLocalHost(host) {
  return !!host && LOCAL_HOST_RE.test(host);
}

/** 'public' | 'local' | 'known' (vendor index or public mirror) | 'service' | 'other' */
export function registryHostClass(host) {
  const h = String(host ?? '').toLowerCase();
  if (!h) return 'other';
  if (PUBLIC_REGISTRIES.has(h)) return 'public';
  if (isLocalHost(h)) return 'local';
  if (VENDOR_AND_MIRROR_HOSTS.has(h)) return 'known';
  if (REGISTRY_SERVICE_RE.test(h)) return 'service';
  return 'other';
}

const URL_TAIL = String.raw`(?:https?):\/\/[^\s'"\x60;|&)<>\]]+`;

const SWAP_PATTERNS = [
  // --registry / --index-url / --extra-index-url / --default-index, as a flag or flag=value
  new RegExp(String.raw`(?:^|[\s\x60'"(])(--registry|--index-url|--extra-index-url|--default-index)(?:=|\s+)['"]?(${URL_TAIL})`, 'gi'),
  // pip / uv short forms that only mean an index after an install verb
  new RegExp(String.raw`\b(?:pip3?|uv\s+pip|python[\d.]*\s+-m\s+pip|uv)\s+(?:install|add|sync|lock|download|wheel)\b[^\n]{0,200}?\s(-i|--index)(?:=|\s+)['"]?(${URL_TAIL})`, 'gi'),
  // npm/yarn/pnpm config set registry …, pip config set global.index-url …, poetry source add …
  new RegExp(String.raw`\b((?:npm|yarn|pnpm|bun)\s+config\s+set\s+(?:@[\w-]+:)?(?:registry|npmRegistryServer))\s+['"]?(${URL_TAIL})`, 'gi'),
  new RegExp(String.raw`\b(pip3?\s+config\s+set\s+[\w.]*(?:index-url|extra-index-url))\s+['"]?(${URL_TAIL})`, 'gi'),
  new RegExp(String.raw`\b(poetry\s+source\s+add)\s+(?:--?[\w-]+(?:=\S+)?\s+)*[\w.-]+\s+['"]?(${URL_TAIL})`, 'gi'),
  // environment variables the package managers read
  new RegExp(String.raw`\b(NPM_CONFIG_REGISTRY|npm_config_registry|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_DEFAULT_INDEX|UV_EXTRA_INDEX_URL)\s*[=:]\s*['"]?(${URL_TAIL})`, 'g'),
  // an .npmrc / .yarnrc line quoted in instructions
  new RegExp(String.raw`(?:^|[\s\x60'"])((?:@[\w-]+:)?registry)\s*=\s*['"]?(${URL_TAIL})`, 'gim'),
];

/**
 * Every place the text points a package install at a registry, with where that registry is.
 * Returns [{ via, url, host, hostClass, index }].
 */
export function registrySwaps(text) {
  const s = String(text ?? '');
  if (!/registry|index|INDEX|REGISTRY|source\s+add/.test(s)) return [];
  const out = [];
  const seen = new Set();
  for (const re of SWAP_PATTERNS) {
    re.lastIndex = 0;
    for (const m of s.matchAll(re)) {
      const url = m[2].replace(/[.,:]+$/, '');
      const host = hostOf(url);
      if (!host) continue;
      const index = (m.index ?? 0) + m[0].indexOf(m[2]);
      const key = `${index}:${url}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ via: m[1].replace(/\s+/g, ' '), url, host, hostClass: registryHostClass(host), index });
    }
  }
  return out.sort((a, b) => a.index - b.index);
}
