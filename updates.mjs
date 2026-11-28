import { digest, hex, unhex, installerKey, unseal } from './crypto.mjs';

const status = document.querySelector('#status');
const unlock = document.querySelector('#unlock');
const downloads = document.querySelector('#downloads');
const fragment = location.hash.slice(1);
if (fragment) history.replaceState(null, '', location.pathname + location.search);

let release;
let accessKey;

async function fetchFile(path) {
  const response = await fetch(path, { cache: 'no-store', credentials: 'omit', redirect: 'error' });
  if (!response.ok) throw new Error('Unable to reach the update feed.');
  return response;
}

function allowDownloads(key) {
  accessKey = key;
  unlock.hidden = true;
  downloads.hidden = false;
  status.textContent = 'Available release: v' + release.version;
}

try {
  release = await (await fetchFile('./updates.json')).json();
  if (!/^\d+\.\d+\.\d+$/.test(release.version)) throw new Error('Invalid release');
  if (/^[0-9a-f]{64}$/.test(fragment) && hex(await digest(unhex(fragment))) === release.keyId) {
    allowDownloads(unhex(fragment));
  } else {
    unlock.hidden = false;
    status.textContent = 'Available release: v' + release.version;
  }
} catch {
  status.textContent = 'The update feed is unavailable. Reload this page to try again.';
}

document.querySelector('#installer').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  event.target.disabled = true;
  try {
    if (file.size > 256 * 1024 * 1024) throw new Error('File too large');
    const key = await installerKey(await file.arrayBuffer());
    const wrapped = release.claims[hex(await digest(key))];
    if (!wrapped) throw new Error('Unrecognized installer');
    allowDownloads(await unseal(key, unhex(wrapped), 'H2MS update access v1'));
  } catch {
    status.textContent = 'This file did not unlock the update. Choose an original H2MS Logger installer.';
  } finally {
    event.target.disabled = false;
    event.target.value = '';
  }
});

for (const button of downloads.querySelectorAll('button')) {
  button.addEventListener('click', async () => {
    button.disabled = true;
    const suffix = button.dataset.platform === 'linux' ? 'arm64.deb' : 'x64-setup.exe';
    const name = 'H2MS-logger_' + release.version + '_' + suffix;
    status.textContent = 'Preparing ' + name + '…';
    try {
      const encrypted = await (await fetchFile('./packages/' + name + '.enc')).arrayBuffer();
      const bytes = await unseal(accessKey, encrypted, name);
      if (hex(await digest(bytes)) !== release.digests[name]) throw new Error('Checksum mismatch');
      const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = name;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      status.textContent = 'Download ready: ' + name;
    } catch {
      status.textContent = 'Could not verify this download. Reload the page and try again.';
    } finally {
      button.disabled = false;
    }
  });
}
