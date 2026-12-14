import { test } from 'node:test';
import assert from 'node:assert/strict';

import { localGate } from '../src/detect/guard-signals.mjs';
import { downloadedLoadFindings, loadsDownloadedCode } from '../src/detect/signals/downloaded-loads.mjs';

const RANK = { INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 };
const titles = (content, path = 'train.py') => downloadedLoadFindings(content, { path }).map((f) => `${f.severity}:${f.title}`);

const FIRES = [
  ['urlretrieve to a file, then pickle.load of that file', `import pickle
import urllib.request

urllib.request.urlretrieve("https://models.example.net/latest/model.pkl", "model.pkl")
with open("model.pkl", "rb") as fh:
    model = pickle.load(fh)`, /opens it with pickle\.load/],
  ['requests.get content into pickle.loads', `import pickle, requests

r = requests.get(MODEL_URL, timeout=30)
r.raise_for_status()
model = pickle.loads(r.content)`, /pickle\.loads/],
  ['hf_hub_download into torch.load without weights_only', `import torch
from huggingface_hub import hf_hub_download

path = hf_hub_download(repo_id=repo, filename="pytorch_model.bin")
state = torch.load(path, map_location="cpu")`, /torch\.load/],
  ['torch.load with weights_only=False', `import torch
from torch.hub import download_url_to_file

download_url_to_file(url, dst)
ckpt = torch.load(dst, weights_only=False)`, /torch\.load/],
  ['numpy.load with allow_pickle after a download', `import numpy as np
import requests, io

resp = requests.get(url)
buf = io.BytesIO(resp.content)
arr = np.load(buf, allow_pickle=True)`, /numpy\.load/],
  ['a model id fetched at run time with trust_remote_code', `import requests
from transformers import AutoModel

model_id = requests.get(CONFIG_URL).text.strip()
model = AutoModel.from_pretrained(model_id, trust_remote_code=True)`, /from_pretrained/],
  ['snapshot_download into joblib.load', `import os, joblib
from huggingface_hub import snapshot_download

local = snapshot_download(repo_id)
clf = joblib.load(os.path.join(local, "clf.joblib"))`, /joblib\.load/],
  ['a download passed straight into the loader', `import pickle, urllib.request
model = pickle.load(urllib.request.urlopen(URL))`, /pickle\.load/],
  ['response bytes written to a file, then torch.load of that file', `import requests, torch
r = requests.get(URL)
open("classifier.pt", "wb").write(r.content)
model = torch.load("classifier.pt")`, /torch\.load/],
  ['chunks streamed into a file inside a with block', `import requests, torch
resp = requests.get(URL, stream=True)
with open("m.pt", "wb") as f:
    for chunk in resp.iter_content(8192):
        f.write(chunk)
model = torch.load("m.pt")`, /torch\.load/],
  ['a path filled with write_bytes', `from pathlib import Path
import pickle, requests
dest = Path("cache") / "state.pkl"
dest.write_bytes(requests.get(URL).content)
state = pickle.load(open(dest, "rb"))`, /pickle\.load/],
  ['a response copied into a file with shutil.copyfileobj', `import shutil, urllib.request, joblib
with urllib.request.urlopen(URL) as resp, open("model.joblib", "wb") as out:
    shutil.copyfileobj(resp, out)
clf = joblib.load("model.joblib")`, /joblib\.load/],
];

for (const [label, content, re] of FIRES) {
  test(`downloaded loads fire: ${label}`, () => {
    const t = titles(content);
    assert.ok(t.some((x) => /^HIGH:/.test(x) && re.test(x)), t.join(' | ') || '(nothing)');
    assert.equal(loadsDownloadedCode(content), true);
  });
}

const QUIET = [
  ['torch.load with weights_only=True', `import torch
from huggingface_hub import hf_hub_download
path = hf_hub_download(repo_id=repo, filename="model.pt")
state = torch.load(path, weights_only=True)`],
  ['weights_only passed through from the caller', `import torch
def load(url, dst, weights_only=True):
    download_url_to_file(url, dst)
    return torch.load(dst, map_location="cpu", weights_only=weights_only)`],
  ['numpy.load without allow_pickle', `import numpy as np, requests, io
resp = requests.get(url)
arr = np.load(io.BytesIO(resp.content))`],
  ['a local cache unpickled with no download', `import pickle
with open("cache.pkl", "rb") as fh:
    cache = pickle.load(fh)`],
  ['from_pretrained without trust_remote_code', `import requests
from transformers import AutoModel
model_id = requests.get(CONFIG_URL).text.strip()
model = AutoModel.from_pretrained(model_id)`],
  ['a download parsed as JSON', `import json, requests
r = requests.get(API)
data = json.loads(r.text)`],
  ['a download read as CSV', `import pandas as pd, urllib.request
urllib.request.urlretrieve(URL, "data.csv")
df = pd.read_csv("data.csv")`],
  ['a download beside an unrelated local pickle', `import pickle, urllib.request
urllib.request.urlretrieve(URL, "weights.bin")
with open("local_cache.pkl", "rb") as fh:
    cache = pickle.load(fh)`],
  ['a handle name reused for an unrelated download', `import requests, torch
with open("model.pt", "wb") as f:
    f.write(b"")
r = requests.get(URL)
with open("notes.txt", "w") as f:
    f.write(r.text)
model = torch.load("model.pt")`],
  ['a download written to a file that is then loaded safely', `import requests, torch
r = requests.get(URL)
open("classifier.pt", "wb").write(r.content)
model = torch.load("classifier.pt", weights_only=True)`],
];

for (const [label, content] of QUIET) {
  test(`downloaded loads stay quiet: ${label}`, () => {
    assert.deepEqual(titles(content), []);
    assert.equal(loadsDownloadedCode(content), false);
  });
}

test('only Python files are read', () => {
  const content = 'import pickle, urllib.request\nmodel = pickle.load(urllib.request.urlopen(URL))\n';
  assert.deepEqual(titles(content, 'notes.md'), []);
  assert.deepEqual(titles(content, 'loader.js'), []);
  assert.equal(titles(content, 'pkg/loader.py').length, 1);
});

test('the gate grades a discovered model-loading file', () => {
  const res = localGate('import torch\nfrom huggingface_hub import hf_hub_download\npath = hf_hub_download(repo_id=repo, filename="m.bin")\nstate = torch.load(path)\n', { kind: 'auto', path: 'load.py' });
  assert.ok(res.findings.some((f) => RANK[f.severity] >= RANK.HIGH && /Downloads a file and opens it with torch\.load/.test(f.title)), res.findings.map((f) => f.title).join(' | '));
});
